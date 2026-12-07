// SPDX-License-Identifier: GPL-3.0-only
// Playback signing ported from jackotom/hongguo-drama/src/native/app-source.js.
// Its SDK algorithms originate in woshishiq1/drpys, commit
// 22261adfa31435e3b3ef5a730b8a2a75bcaf1715. Tables are protocol constants.
package hongguo

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var signingStarted = time.Now().UnixMilli()
var signingNonce = func() string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}()

func random32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return binary.LittleEndian.Uint32(b[:])
}
func le32(v uint32) []byte        { return binary.LittleEndian.AppendUint32(nil, v) }
func be32(v uint32) []byte        { return binary.BigEndian.AppendUint32(nil, v) }
func unhex(s string) []byte       { b, _ := hex.DecodeString(s); return b }
func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// signedRequest is a POST of payload to an app API, signed as playback's.
func signedRequest(ctx context.Context, api string, payload []byte, dev *device, now time.Time) (*http.Request, error) {
	if isMobileV5PlaybackAPI(api, activeProfile().raw.Playback) {
		return signedMobileRequestURL(ctx, api, payload, dev, now)
	}
	return signedAPIRequest(ctx, http.MethodPost, api, nil, payload, dev, now)
}

// The signed bytes must be exactly the bytes sent in the URL and POST body.
// Search ticket values until Medusa uses the supported branch, as upstream does.
func signedAPIRequest(ctx context.Context, method, api string, params url.Values, payload []byte, dev *device, now time.Time) (*http.Request, error) {
	prof := activeProfile()
	q := url.Values{}
	for k, v := range prof.baseDeviceQuery() {
		q.Set(k, v)
	}
	q.Set("device_id", dev.DeviceID)
	q.Set("iid", dev.IID)
	q.Set("cdid", dev.CDID)
	for k, values := range params {
		q[k] = append([]string(nil), values...)
	}
	ts := uint32(now.Unix())
	q.Set("ts", strconv.FormatUint(uint64(ts), 10))
	for n := 0; n < 128; n++ {
		ticket := strconv.FormatInt(now.UnixMilli()+int64(n), 10)
		q.Set("_rticket", ticket)
		query := strings.ReplaceAll(q.Encode(), "+", "%20")
		queryHash := sm3([]byte(query))
		bodyHash := signingBodyHash(payload)
		if signingBranch(queryHash, bodyHash[:], ts) != 0 {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, method, api+"?"+query, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		for k, v := range map[string]string{
			"User-Agent": prof.raw.Playback.PlaybackUA, "Accept": "application/json; charset=utf-8,application/x-protobuf",
			"Content-Type": "application/json; charset=UTF-8", "x-ss-req-ticket": ticket,
			"sdk-version": "2", "x-xs-from-web": "0", "x-khronos": strconv.FormatUint(uint64(ts), 10),
			"x-gorgon": xGorgon(query, payload, ts, uint16(random32())),
			"x-ladon":  base64.StdEncoding.EncodeToString(be32(ts)),
			"x-argus":  base64.StdEncoding.EncodeToString(le32(ts)),
			"x-helios": helios(ts, random32()),
			"x-medusa": buildMedusa(query, payload, ts, dev, signingNonce, signingStarted, random32, q.Get("version_name")),
			"x-tt-dt":  "", "x-tt-store-region": "cn", "x-tt-store-region-src": "did",
		} {
			req.Header.Set(k, v)
		}
		if req.URL.Path == "/novel/player/multi_video_model/v1/" {
			// The legacy playback API now requires the full 551 envelope. Its
			// timestamp placeholders and Medusa combination return HTTP 200 with
			// an empty body; keep other app APIs on their existing SDK profile.
			// x-medusa is KEPT (not deleted): since 2026-11-23 the service
			// requires it on player endpoints — MyDouyin kept it on
			// video_model/v1/ for the same reason (PR #25) — and the
			// x-medusa-deleted variant returns an empty 200 (verified live
			// 2026-12-07). Only the legacy fallback route posts here.
			req.Header.Set("x-argus", playbackArgus(query, payload, ts, random32()))
			req.Header.Set("x-ladon", playbackLadon(ts, q.Get("aid"), random32()))
		}
		if payload != nil {
			req.Header.Set("x-ss-stub", strings.ToUpper(hex.EncodeToString(bodyHash[:])))
		} else {
			req.Header.Del("Content-Type")
			req.Header.Set("x-tt-request-tag", "t=0;n=0")
			req.Header.Set("passport-sdk-version", "50561")
		}
		if dev.Cookie != "" {
			req.Header.Set("Cookie", dev.Cookie)
		}
		return req, nil
	}
	return nil, errors.New("无法生成播放请求签名")
}

// GET has no body: the SDK signs sixteen zero bytes, not MD5 of an empty body.
func signingBodyHash(body []byte) [16]byte {
	if body == nil {
		return [16]byte{}
	}
	return md5.Sum(body)
}

func helios(ts, random uint32) string {
	return heliosWithLicense(ts, random, "1588093228")
}

func heliosWithLicense(ts, random uint32, license string) string {
	digest := md5.Sum(join(le32(random), []byte("8662")))
	key := []byte(hex.EncodeToString(digest[:]))
	schedule := arxSchedule(key, -61)
	plain := pkcs7([]byte(fmt.Sprintf("%d-%s-8662", ts, license)))
	out := le32(random)
	for at := 0; at < len(plain); at += 16 {
		a, b := binary.LittleEndian.Uint64(plain[at:]), binary.LittleEndian.Uint64(plain[at+8:])
		for i := 0; i < arxScheduleRounds; i++ {
			b = schedule[i] ^ (a + bits.RotateLeft64(b, -8))
			a = b ^ bits.RotateLeft64(a, -61)
		}
		out = binary.LittleEndian.AppendUint64(out, a)
		out = binary.LittleEndian.AppendUint64(out, b)
	}
	return base64.StdEncoding.EncodeToString(out)
}

// Minimal protobuf encoding for the signing SDK's envelope (sint uses zigzag).
type signField struct {
	tag   int
	value any
}

func sf(tag int, value any) signField { return signField{tag, value} }
func proto(fields ...signField) []byte {
	var out []byte
	for _, f := range fields {
		switch v := f.value.(type) {
		case int:
			out = binary.AppendUvarint(out, uint64(f.tag<<3))
			out = binary.AppendUvarint(out, uint64(int64(v)<<1)^uint64(int64(v)>>63))
		case int64:
			out = binary.AppendUvarint(out, uint64(f.tag<<3))
			out = binary.AppendUvarint(out, uint64(v<<1)^uint64(v>>63))
		case uint32:
			out = binary.AppendUvarint(out, uint64(f.tag<<3))
			out = binary.AppendUvarint(out, uint64(v)*2)
		case float32:
			out = binary.AppendUvarint(out, uint64(f.tag<<3|5))
			out = append(out, 0, 0, 0, 0) // SDK's zero-valued sensors
		case string:
			if v != "" {
				out = appendProtoBytes(out, f.tag, []byte(v))
			}
		case []byte:
			out = appendProtoBytes(out, f.tag, v)
		default:
			panic("unsupported signing field")
		}
	}
	return out
}
func appendProtoBytes(out []byte, tag int, b []byte) []byte {
	out = binary.AppendUvarint(out, uint64(tag<<3|2))
	out = binary.AppendUvarint(out, uint64(len(b)))
	return append(out, b...)
}
func deviceProto(id, nonce string, started int64) []byte {
	return proto(sf(1, 1), sf(2, 2), sf(3, "8662"), sf(4, id), sf(5, nonce), sf(6, "!noperm!"), sf(7, -888888), sf(8, -888888), sf(9, 3), sf(10, -888888), sf(11, "!notset!"), sf(12, "Asia/Shanghai,8"), sf(13, "zh_CN"), sf(14, 4), sf(16, float32(0)), sf(17, float32(0)), sf(18, float32(0)), sf(19, float32(0)), sf(20, float32(0)), sf(21, float32(0)), sf(22, "16"), sf(23, 41), sf(24, 36), sf(25, started), sf(26, started), sf(27, started), sf(28, started), sf(29, -1), sf(30, "25053RT47C"), sf(31, "Redmi"), sf(32, "25053RT47C"), sf(33, "25053RT47C"), sf(34, "Xiaomi"), sf(35, "Redmi"), sf(36, "Redmi"), sf(38, 31))
}

func buildMedusa(query string, body []byte, ts uint32, dev *device, nonce string, started int64, nextRandom func() uint32, versionName string) string {
	bh := signingBodyHash(body)
	qh := sm3([]byte(query))
	f13 := hashF13(qh, bh[:], ts)
	nested := proto(sf(1, 111), sf(2, 10), sf(3, 694367), sf(5, 586952199))
	messageRand := nextRandom()
	envLaunch := int(uint64(nextRandom())*21>>32) + 100
	envPID := int(uint64(nextRandom())*2000>>32) + 10001
	env := proto(sf(1, envLaunch), sf(2, 146331399), sf(3, 146331396), sf(5, 7), sf(6, "v04.06.04.03-bugfix"), sf(7, envPID), sf(12, deviceProto(dev.DeviceID, nonce, started)), sf(13, proto(sf(1, ts), sf(2, -2), sf(4, 200))), sf(14, versionName))
	queryHash := sm3(join([]byte(query), bh[:], []byte("none")))
	message := proto(sf(1, unhex("f7e85ffad7d7dc3bd62ac87057cf6118")), sf(2, 3), sf(3, messageRand), sf(4, "8662"), sf(5, dev.DeviceID), sf(6, "1588093228"), sf(7, versionName), sf(8, "v04.06.04-ml-android"), sf(9, 67503104), sf(10, unhex("0000000000000000")), sf(12, ts), sf(13, f13), sf(14, qh[:6]), sf(15, nested), sf(16, nonce), sf(17, ts), sf(19, queryHash), sf(20, "none"), sf(21, 369), sf(23, env), sf(24, `{"cmr":16777216,"cmr2":16777216,"un_h":1879194040,"vpn":0,"kd":0,"fkd":3672518972,"pd":-1872573247,"dyn":"","do":0,"tk":true}`))
	random := nextRandom()
	signKey := unhex("8ebdfa3806ecc5cee79423e6029ed82540bc2218bb7eaef71cb691f7aa8aa2f5")
	hash := sm3(join(signKey, le32(random), signKey))
	d1 := (random >> 16) & 255
	seed := le32(^((d1<<11 | random>>24) ^ (d1 >> 5) ^ d1))
	transformed := join(unhex("0000000000000000"), xmxor(message, hash))
	for i, j := 0, len(transformed)-1; i < j; i, j = i+1, j-1 {
		transformed[i], transformed[j] = transformed[j], transformed[i]
	}
	for i := range transformed {
		transformed[i] ^= seed[(^i)&3]
	}
	check := uint32(qh[0]&63)<<14 | 0x18000001 | uint32(f13[0]&63)<<8
	packed := join([]byte{0x35}, le32(nextRandom()), le32(check), transformed, []byte{byte(random >> 16), byte(random >> 24)})
	encrypted := newAesV3(unhex("f1593376766ea98d34f31b057a9d5be4"), ts).encrypt(packed, unhex("1fe109a4125283f418de9e051a969e12"))
	version := unhex("03000000f7e85ffad7d7dc3bd62ac87057cf6118")
	var prefix []byte
	for i := 0; i < 20; i += 4 {
		prefix = append(prefix, le32(binary.LittleEndian.Uint32(version[i:])^ts)...)
	}
	return base64.StdEncoding.EncodeToString(join(prefix, []byte{byte(random), byte(random >> 8), 0, 1}, encrypted))
}
