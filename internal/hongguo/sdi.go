// SPDX-License-Identifier: GPL-3.0-only
// SDI get_token: the official SDK token exchange that fills Medusa
// field 16, implemented from the wire specification documented in
// ~/workspace/scratch/hongguo-desktop-dig/REPORT.md (no third-party
// code copied; protocol constants are ByteDance wire facts, in the
// same class as the sign key already in sign_v5.go).
//
// Wire shape: the request plaintext is a protobuf device payload,
// zlib-compressed into a length-prefixed container, framed with a
// CRC16, encrypted XTEA-CBC (round count derived from the nonce)
// under the inner key, wrapped with a check byte and the nonce, then
// AES-128-CBC under the common key (key||IV). That ciphertext rides
// in a protobuf packet {1: request magic, 2: 2, 3: 2, 4: ciphertext,
// 5: millis*2} posted to mssdk.zijieapi.com/sdi/get_token, signed
// with the V5 factor set (flags=2, field 16 = previous token or
// empty). The response packet {1: response magic, 2: 2, 6:
// ciphertext} decrypts the same way to {1: token, 2: status}:
// status 200 uses the token directly, 202 exchanges once more
// presenting it. Tokens are cached per device in memory and, when
// SDITokenFile is set, on disk. Any failure leaves the synthetic
// field-16 token in place — SDI is an upgrade, never a dependency.
package hongguo

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

var (
	sdiCommonKey = unhex("6fda42c82dc6084103cb078972edb06fa33ceb7a623b8a9d045c773a8602486c")
	sdiInnerKey  = unhex("782399bdfacedead3230313030343034")
)

const (
	sdiOrigin       = "https://mssdk.zijieapi.com"
	sdiPath         = "/sdi/get_token"
	sdiMarker       = "!notset!"
	sdiUnavailable  = -999999
	sdiRequestMagic = 0x20200422 << 1
	sdiRespMagic    = 0x20120312 << 1
)

// SDITokenFile, when set, persists exchanged tokens keyed by device id
// so a reused identity does not re-exchange every process start.
var SDITokenFile string

type sdiToken struct {
	Value  string `json:"value"`
	Status int64  `json:"status"`
}

var (
	sdiMu     sync.Mutex
	sdiCache  = map[string]sdiToken{}
	sdiCount  atomic.Int64
	sdiLadon  atomic.Uint32
	sdiLoaded bool
)

// --- codec ---------------------------------------------------------------

func sdiEncodeRequest(plaintext []byte, millis int64, nonce [4]byte, frameHead byte) ([]byte, error) {
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	if _, err := zw.Write(plaintext); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	comp := compressed.Bytes()
	if len(comp) < 2 || comp[0] != 0x78 {
		return nil, errors.New("sdi: zlib header")
	}
	comp[1] = 0x01 // 32 KiB window, FLEVEL=0, as the native encoder emits
	container := join(le32(uint32(len(plaintext))), comp)
	ciphertext := sdiEncrypt(container, nonce, frameHead)
	var packet []byte
	packet = appendProtoNumber(packet, 1, sdiRequestMagic)
	packet = appendProtoNumber(packet, 2, 2)
	packet = appendProtoNumber(packet, 3, 2)
	packet = appendProtoBytes(packet, 4, ciphertext)
	packet = appendProtoNumber(packet, 5, uint64(millis)*2)
	return packet, nil
}

func appendProtoNumber(out []byte, tag int, value uint64) []byte {
	out = binary.AppendUvarint(out, uint64(tag<<3))
	return binary.AppendUvarint(out, value)
}

func sdiEncrypt(container []byte, nonce [4]byte, frameHead byte) []byte {
	padding := (8 - len(container)%8) & 7
	start := 1 + ((padding - 1) & 3)
	if padding == 0 {
		start = 1 + ((-1) & 3)
	}
	end := start + len(container)
	frame := make([]byte, len(container)+8+padding)
	frame[0] = frameHead&0xf8 | byte(padding)
	copy(frame[start:end], container)
	offset := end
	if start >= 3 {
		offset = 1
	}
	binary.BigEndian.PutUint16(frame[offset:offset+2], sdiCRC16(container))
	sdiXTEACrypt(frame, nonce, true)
	outer := make([]byte, 0, len(frame)+21)
	outer = append(outer, frame[0]^3)
	outer = append(outer, frame...)
	outer = append(outer, nonce[:]...)
	return sdiAESEncrypt(outer)
}

func sdiDecrypt(ciphertext []byte) ([]byte, error) {
	outer, err := sdiAESDecrypt(ciphertext)
	if err != nil {
		return nil, err
	}
	if len(outer) < 13 || (len(outer)-5)%8 != 0 || outer[0]^outer[1] != 3 {
		return nil, errors.New("sdi: outer frame")
	}
	var nonce [4]byte
	copy(nonce[:], outer[len(outer)-4:])
	frame := append([]byte(nil), outer[1:len(outer)-4]...)
	sdiXTEACrypt(frame, nonce, false)
	return sdiInflateFrame(frame)
}

func sdiInflateFrame(frame []byte) ([]byte, error) {
	if len(frame) < 8 {
		return nil, errors.New("sdi: short frame")
	}
	padding := int(frame[0] & 7)
	start := 1 + ((padding - 1) & 3)
	if padding == 0 {
		start = 1 + ((-1) & 3)
	}
	length := len(frame) - 8 - padding
	if length < 4 || start+length > len(frame) {
		return nil, errors.New("sdi: frame bounds")
	}
	container := frame[start : start+length]
	expected := int(binary.LittleEndian.Uint32(container[:4]))
	if expected > 64*1024 {
		return nil, errors.New("sdi: plaintext too large")
	}
	zr, err := zlib.NewReader(bytes.NewReader(container[4:]))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	plain, err := io.ReadAll(io.LimitReader(zr, int64(expected)+1))
	if err != nil || len(plain) != expected {
		return nil, errors.New("sdi: inflate")
	}
	return plain, nil
}

func sdiXTEACrypt(data []byte, nonce [4]byte, encrypt bool) {
	var words [4]uint32
	for i := range words {
		words[i] = binary.BigEndian.Uint32(sdiInnerKey[i*4:])
	}
	rounds := 32 + 8*(binary.LittleEndian.Uint32(nonce[:])%5)
	iv := append(append([]byte(nil), nonce[:]...), le32(0x20200427)...)
	mix := func(value, sum, index uint32) uint32 {
		return ((value<<4 ^ value>>5) + value) ^ (sum + words[index&3])
	}
	previous := iv
	for at := 0; at+8 <= len(data); at += 8 {
		block := data[at : at+8]
		if encrypt {
			for i := range block {
				block[i] ^= previous[i]
			}
			left, right := binary.BigEndian.Uint32(block), binary.BigEndian.Uint32(block[4:])
			var sum uint32
			for r := uint32(0); r < rounds; r++ {
				left += mix(right, sum, sum)
				sum += 0x9e3779b9
				right += mix(left, sum, sum>>11)
			}
			binary.BigEndian.PutUint32(block, left)
			binary.BigEndian.PutUint32(block[4:], right)
			previous = append([]byte(nil), block...)
		} else {
			cipherBlock := append([]byte(nil), block...)
			left, right := binary.BigEndian.Uint32(block), binary.BigEndian.Uint32(block[4:])
			sum := rounds * 0x9e3779b9
			for r := uint32(0); r < rounds; r++ {
				right -= mix(left, sum, sum>>11)
				sum -= 0x9e3779b9
				left -= mix(right, sum, sum)
			}
			binary.BigEndian.PutUint32(block, left)
			binary.BigEndian.PutUint32(block[4:], right)
			for i := range block {
				block[i] ^= previous[i]
			}
			previous = cipherBlock
		}
	}
}

func sdiAESEncrypt(data []byte) []byte {
	block, _ := aes.NewCipher(sdiCommonKey[:16])
	padding := aes.BlockSize - len(data)%aes.BlockSize
	data = append(data, bytes.Repeat([]byte{byte(padding)}, padding)...)
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, sdiCommonKey[16:]).CryptBlocks(out, data)
	return out
}

func sdiAESDecrypt(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 || len(data) > 128*1024 {
		return nil, errors.New("sdi: aes length")
	}
	block, _ := aes.NewCipher(sdiCommonKey[:16])
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, sdiCommonKey[16:]).CryptBlocks(out, data)
	padding := int(out[len(out)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(out) {
		return nil, errors.New("sdi: aes padding")
	}
	for _, b := range out[len(out)-padding:] {
		if int(b) != padding {
			return nil, errors.New("sdi: aes padding")
		}
	}
	return out[:len(out)-padding], nil
}

func sdiCRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// --- protobuf reading -----------------------------------------------------

type protoFieldValue struct {
	tag    int
	varint uint64
	bytes  []byte
	isNum  bool
}

func readProtoFields(data []byte) ([]protoFieldValue, error) {
	var out []protoFieldValue
	for len(data) > 0 {
		key, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, errors.New("sdi: proto key")
		}
		data = data[n:]
		f := protoFieldValue{tag: int(key >> 3)}
		switch key & 7 {
		case 0:
			v, n := binary.Uvarint(data)
			if n <= 0 {
				return nil, errors.New("sdi: proto varint")
			}
			f.varint, f.isNum = v, true
			data = data[n:]
		case 2:
			l, n := binary.Uvarint(data)
			if n <= 0 || l > uint64(len(data)-n) {
				return nil, errors.New("sdi: proto bytes")
			}
			f.bytes = data[n : n+int(l)]
			data = data[n+int(l):]
		case 1:
			if len(data) < 8 {
				return nil, errors.New("sdi: proto fixed64")
			}
			data = data[8:]
		case 5:
			if len(data) < 4 {
				return nil, errors.New("sdi: proto fixed32")
			}
			data = data[4:]
		default:
			return nil, errors.New("sdi: proto wire")
		}
		out = append(out, f)
	}
	return out, nil
}

func zigzagDecode(v uint64) int64 { return int64(v>>1) ^ -int64(v&1) }

func sdiDecodeResponse(packet []byte) (sdiToken, error) {
	fields, err := readProtoFields(packet)
	if err != nil {
		return sdiToken{}, err
	}
	var magic, version uint64
	var ciphertext []byte
	var status *int64
	for _, f := range fields {
		switch {
		case f.tag == 1 && f.isNum:
			magic = f.varint
		case f.tag == 2 && f.isNum:
			version = f.varint
		case f.tag == 3 && f.isNum:
			s := zigzagDecode(f.varint)
			status = &s
		case f.tag == 6 && !f.isNum && ciphertext == nil:
			ciphertext = f.bytes
		}
	}
	if magic != sdiRespMagic || version != 2 {
		return sdiToken{}, errors.New("sdi: response envelope")
	}
	if ciphertext == nil {
		if status != nil {
			return sdiToken{}, fmt.Errorf("sdi: exchange refused (%d)", *status)
		}
		return sdiToken{}, errors.New("sdi: no token field")
	}
	plain, err := sdiDecrypt(ciphertext)
	if err != nil {
		return sdiToken{}, err
	}
	inner, err := readProtoFields(plain)
	if err != nil {
		return sdiToken{}, err
	}
	var tok sdiToken
	var haveStatus bool
	for _, f := range inner {
		switch {
		case f.tag == 1 && !f.isNum && tok.Value == "":
			if len(f.bytes) > 256 {
				return sdiToken{}, errors.New("sdi: token too long")
			}
			tok.Value = string(f.bytes)
		case f.tag == 2 && f.isNum && !haveStatus:
			tok.Status = zigzagDecode(f.varint)
			haveStatus = true
		}
	}
	if !haveStatus || tok.Value == "" {
		return sdiToken{}, errors.New("sdi: token fields")
	}
	if tok.Status != 200 && tok.Status != 202 {
		return sdiToken{}, fmt.Errorf("sdi: token status %d", tok.Status)
	}
	return tok, nil
}

// --- payload ---------------------------------------------------------------

var sdiUnavailableText = []int{1, 19, 20, 23, 28, 31, 32, 38, 39, 50, 53, 93, 94, 95, 96, 109, 110, 111, 115, 135, 2000, 2001}
var sdiUnavailableNumber = []int{13, 29, 30, 36, 37, 41, 42, 43, 49, 51, 52, 56, 57, 58, 59, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 113, 114, 116, 117, 118}

func sdiPayload(dev *device, previousToken string) []byte {
	prof := activeProfile()
	pb := prof.raw.Playback
	type field struct {
		tag   int
		value any
	}
	fields := []field{}
	for _, tag := range sdiUnavailableText {
		fields = append(fields, field{tag, sdiMarker})
	}
	for _, tag := range sdiUnavailableNumber {
		fields = append(fields, field{tag, sdiUnavailable})
	}
	fields = append(fields,
		field{2, pb.Register.DeviceBrand},
		field{3, pb.Register.DeviceModel},
		field{5, "Android"},
		field{6, pb.MobileOSVersion},
		field{7, "1280*2772"},
		field{9, "W528JS release-keys"},
		field{12, "Asia/Shanghai,8"},
		field{8, 520},
		field{48, 36},
	)
	sort.SliceStable(fields, func(i, j int) bool { return fields[i].tag < fields[j].tag })
	var deviceFields []signField
	for _, f := range fields {
		deviceFields = append(deviceFields, sf(f.tag, f.value))
	}
	parts := []signField{sf(1, proto(deviceFields...))}
	if previousToken != "" {
		parts = append(parts, sf(2, previousToken))
	}
	parts = append(parts,
		sf(3, "android"),
		sf(4, pb.MedusaV5.SDKVersion),
		sf(5, int(pb.MedusaV5.SDKCode)),
		sf(6, "8662"),
		sf(7, pb.FullVersionName),
		sf(8, dev.DeviceID),
		sf(11, sdiUnavailable),
		sf(16, sdiUnavailable),
		sf(17, sdiMarker),
	)
	return proto(parts...)
}

// --- exchange ---------------------------------------------------------------

func sdiQuery(dev *device, ticket int64) string {
	prof := activeProfile()
	pb := prof.raw.Playback
	pairs := [][2]string{
		{"lc_id", pb.MedusaV5.License}, {"platform", "android"}, {"device_platform", "android"},
		{"sdk_ver", pb.MedusaV5.SDKVersion}, {"sdk_ver_code", strconv.Itoa(int(pb.MedusaV5.SDKCode))},
		{"app_ver", pb.FullVersionName}, {"version_code", pb.FullVersionCode}, {"aid", "8662"},
		{"sdkid", ""}, {"subaid", ""}, {"iid", dev.IID}, {"did", dev.DeviceID}, {"bd_did", ""},
		{"client_type", "inhouse"}, {"region_type", "ml"}, {"mode", "2"},
		{"full_update_version_code", pb.FullVersionCode},
		{"os", "android"}, {"ssmix", "a"}, {"_rticket", strconv.FormatInt(ticket, 10)},
		{"cdid", dev.CDID}, {"channel", pb.MobileChannel}, {"app_name", "novelread"},
		{"version_name", pb.FullVersionName}, {"manifest_version_code", pb.FullVersionCode},
		{"update_version_code", pb.FullVersionCode}, {"resolution", "1280*2772"}, {"dpi", "520"},
		{"device_type", pb.Register.DeviceModel}, {"device_brand", pb.Register.DeviceBrand},
		{"language", "zh"}, {"os_api", "36"}, {"os_version", pb.MobileOSVersion}, {"ac", "wifi"},
		{"host_abi", "arm64-v8a"}, {"dragon_device_type", "phone"}, {"pv_player", pb.FullVersionCode},
		{"compliance_status", "0"}, {"need_personal_recommend", "1"}, {"player_so_load", "1"},
		{"is_android_pad_screen", "0"}, {"rom_version", "W528JS release-keys"},
		{"device_id", dev.DeviceID}, {"klink_egdi", ""},
	}
	var b strings.Builder
	for i, kv := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(kv[0])
		b.WriteByte('=')
		b.WriteString(strings.ReplaceAll(url.QueryEscape(kv[1]), "%2A", "*"))
	}
	return b.String()
}

func sdiMedusa(query string, body []byte, ts uint32, ticket int64, dev *device, token string) string {
	prof := activeProfile()
	pb := prof.raw.Playback
	m5 := pb.MedusaV5
	bh := md5.Sum(body)
	qh := sm3([]byte(query))
	f13 := hashF13Profile(qh, bh[:], ts, true)
	count := sdiCount.Add(1)
	counters := proto(sf(1, count), sf(2, 694367), sf(3, 694367), sf(5, 694367))
	env := proto(sf(1, 1), sf(6, m5.EnvVersion), sf(7, os.Getpid()),
		sf(8, "seo_laxin_pc_android"), sf(12, fullMobileDeviceProof(dev)),
		sf(13, []byte{}), sf(14, pb.FullVersionName), sf(15, 2114), sf(19, ticket))
	runtimeJSON := `{"cmr":16777216,"cmr2":16777216,"vpn":0,"kd":0,"dyn":"","do":0,"tk":false}`
	if token != "" {
		runtimeJSON = `{"cmr":16777216,"cmr2":16777216,"vpn":0,"kd":0,"dyn":"","do":0,"tk":true}`
	}
	flags := make([]byte, 8)
	binary.LittleEndian.PutUint64(flags, 2)
	message := proto(sf(1, prof.magic), sf(2, 5), sf(3, random32()), sf(4, "8662"),
		sf(5, dev.DeviceID), sf(6, m5.License), sf(7, pb.FullVersionName), sf(8, m5.SDKVersion),
		sf(9, m5.SDKCode), sf(10, flags), sf(12, ts), sf(13, f13), sf(14, qh[:6]),
		sf(15, counters), sf(16, []byte(token)), sf(17, ts), sf(20, "none"), sf(21, 369),
		sf(23, env), sf(24, runtimeJSON))
	key, iv := md5.Sum(prof.signKey[:16]), md5.Sum(prof.signKey[16:])
	return medusaSeal(v5MedusaHead, v5MedusaPrefixWord, prof.magic, prof.signKey, ts, random32(), random32(), message, qh, f13, key[:], iv[:], true)
}

func sdiExchange(ctx context.Context, dev *device, previousToken string) (sdiToken, error) {
	now := signingNow()
	ticket := now.UnixMilli()
	ts := uint32(now.Unix())
	var nonce [4]byte
	var head [1]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(head[:])
	body, err := sdiEncodeRequest(sdiPayload(dev, previousToken), ticket, nonce, head[0])
	if err != nil {
		return sdiToken{}, err
	}
	query := sdiQuery(dev, ticket)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sdiOrigin+sdiPath+"?"+query, bytes.NewReader(body))
	if err != nil {
		return sdiToken{}, err
	}
	// Ladon allocation state, same recurrence as the full-mobile path.
	var checksum uint64
	for _, b := range []byte(activeProfile().raw.Playback.MedusaV5.License) {
		checksum ^= uint64(b)
		for i := 0; i < 8; i++ {
			if checksum&1 != 0 {
				checksum = checksum>>1 ^ 0x95ac9329ac4bc9b5
			} else {
				checksum >>= 1
			}
		}
	}
	allocation := uint64(random32())<<32 | uint64(random32())
	ladon := sdiLadon.Load() ^ uint32(bits.RotateLeft64((allocation&^15)^checksum^uint64(ts), 4))
	sdiLadon.Store(ladon)
	stub := md5.Sum(body)
	cookie := dev.Cookie
	if cookie == "" {
		cookie = "install_id=" + dev.IID
	}
	for k, v := range map[string]string{
		"Content-Type":              "application/octet-stream",
		"Accept":                    "*/*",
		"x-tt-request-tag":          "t=0;n=0",
		"x-ss-dp":                   "8662",
		"Cookie":                    cookie,
		"x-khronos":                 strconv.FormatUint(uint64(ts), 10),
		"x-argus":                   base64.StdEncoding.EncodeToString(le32(ts)),
		"x-ladon":                   base64.StdEncoding.EncodeToString(be32(ladon)),
		"x-gorgon":                  sdkGorgon(query, body, ts, uint16(random32()), 2, [4]byte{0, 3, 10, 4}),
		"x-helios":                  heliosWithLicense(ts, random32(), activeProfile().raw.Playback.MedusaV5.License),
		"x-medusa":                  sdiMedusa(query, body, ts, ticket, dev, previousToken),
		"User-Agent":                activeProfile().raw.Playback.FullMobileUA,
		"x-vc-bdturing-sdk-version": "4.0.3.cn",
		"x-ss-stub":                 strings.ToUpper(hex.EncodeToString(stub[:])),
		"x-tt-trace-id":             "00-" + randomHex(16) + "-" + randomHex(8) + "-01",
	} {
		req.Header.Set(k, v)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return sdiToken{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return sdiToken{}, fmt.Errorf("sdi: HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return sdiToken{}, err
	}
	if len(data) == 0 {
		return sdiToken{}, errors.New("sdi: empty response")
	}
	return sdiDecodeResponse(data)
}

// ensureSDIToken exchanges (and on 202 refreshes) the SDK token for a
// device, caching it. Best-effort: on failure the device keeps the
// synthetic field-16 token.
func ensureSDIToken(ctx context.Context, dev *device) string {
	if !sdiExchangeEnabled {
		return dev.sdiToken
	}
	if dev.sdiToken != "" {
		return dev.sdiToken
	}
	sdiMu.Lock()
	if !sdiLoaded {
		sdiLoaded = true
		if SDITokenFile != "" {
			if b, err := os.ReadFile(SDITokenFile); err == nil {
				_ = json.Unmarshal(b, &sdiCache)
			}
		}
	}
	cached, ok := sdiCache[dev.DeviceID]
	sdiMu.Unlock()
	if ok && cached.Value != "" && (cached.Status == 200 || cached.Status == 202) {
		if cached.Status == 200 {
			dev.sdiToken = cached.Value
			return dev.sdiToken
		}
		// 202: refresh presenting the cached token.
		if tok, err := sdiExchange(ctx, dev, cached.Value); err == nil {
			return storeSDIToken(dev, tok)
		}
		dev.sdiToken = cached.Value
		return dev.sdiToken
	}
	tok, err := sdiExchange(ctx, dev, "")
	if err != nil {
		return ""
	}
	if tok.Status == 202 {
		if refreshed, err := sdiExchange(ctx, dev, tok.Value); err == nil {
			tok = refreshed
		}
	}
	return storeSDIToken(dev, tok)
}

func storeSDIToken(dev *device, tok sdiToken) string {
	dev.sdiToken = tok.Value
	sdiMu.Lock()
	sdiCache[dev.DeviceID] = tok
	if SDITokenFile != "" {
		if b, err := json.Marshal(sdiCache); err == nil {
			_ = os.MkdirAll(filepath.Dir(SDITokenFile), 0o755)
			tmp := SDITokenFile + ".tmp"
			if os.WriteFile(tmp, b, 0o600) == nil {
				_ = os.Rename(tmp, SDITokenFile)
			}
		}
	}
	sdiMu.Unlock()
	return dev.sdiToken
}
