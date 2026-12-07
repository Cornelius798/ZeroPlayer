// SPDX-License-Identifier: GPL-3.0-only
// x-argus 551 — the playback envelope (spec §5), rewritten from the spec.
// Protocol constants are ByteDance wire facts; the implementation is ours.
//
// Shape (spec §5):
//  1. Hashes: bodyHash = SM3(MD5(body)) (16 zero bytes for an empty body),
//     queryHash = SM3(query) (16 zero bytes if the query is empty). Only
//     the first 6 bytes of each go into the bean.
//  2. Protobuf bean, plain varints (not zig-zag): field 1 1077940818,
//     2 = 2, 3 = nonce, 4 = aid, 5 = device_id, 6 = licence
//     "1611921764", 7 = version_name, 8 = "v04.04.05-ov-android",
//     9 = 134744640, 10 = eight zero bytes, 11 = 0, 12 = ts<<1,
//     13 = bodyHash[:6], 14 = queryHash[:6], 15 = counters
//     (1:1, 2:1, 3:1, 7:0xc792eccc), 16 = iid, 20 = "none", 21 = 738,
//     23 = device message (1:"NX551J", 2:8196, 4:0x80e0d800), 25 = 2.
//  3. PKCS#7 pad the bean to a 16-byte multiple (a whole block is added
//     when already aligned).
//  4. Simon 64/128, 72 rounds. The 32-byte sign key is the first 4 round
//     keys (little-endian); rounds 4-71 expand with z =
//     0x3dc94c3a046d678b: k[i] = ~k[i-4] ^ x ^ ((z >> ((i-4)%62)) & 1) ^ 3
//     where x = rotl(k[i-1],-3) ^ k[i-3], x ^= rotl(x,-1). Each 16-byte
//     block: a, b = b, a ^ (rotl(b,1) & rotl(b,8)) ^ rotl(b,2) ^ rk.
//  5. Frame: mask || ciphertext || tail; XOR every byte after the mask
//     with the repeating 8-byte mask; reverse the whole frame; append
//     "ao" (0x61 0x6f); PKCS#7 pad again.
//  6. AES-128-CBC encrypt with the fixed key/IV below.
//  7. x-argus = base64(0xf2 0x81 || ciphertext).
//
// The real Argus 551 is required on multi_video_model/v1/ and on
// video_model/v1/ (single-video route, alongside the V5 Medusa — since
// 2026-11-23 the service requires x-medusa on player endpoints, so the
// old "delete x-medusa when Argus is present" behaviour returns an empty
// 200 now). The v5_full route does not use Argus, so it may keep working
// while Argus routes fail — a useful diagnostic.
//
// Do not confuse this with the danmaku Argus (commentArgus in
// danmaku_sign.go): that one signs a different message with a derived
// key and its own frame. It is a separate module (Phase 2 step 9); the
// two share only the Simon 64/128 primitive (simon64ExpandKey /
// simon64Encrypt, shared since module 8) — the bean, key derivation,
// and frame stay danmaku-specific.
package hongguo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"net/url"
)

// Argus 551 wire constants (spec §5). All hardcoded — no profile
// override. A new Argus version (551 → 552, new bean fields, new Simon
// key) needs a code change + rebuild + a new vector in
// testdata/playback-551.json.
const (
	argusSignKeyHex = "fc78e0a9657a0c748ce51559903ccf03510e51d3cff232d71343e88a321c5304"
	argusAESKeyHex  = "d31e3718288a1027baab59f146a09a9c"
	argusAESIVHex   = "ea180a0336ed352fcd24e4d50018ae54"
	argusMaskHex    = "f2f7fcfff2f7fcff"
	argusTailHex    = "eafb2cfe8568519154"

	argusBeanField1  = 1077940818
	argusBeanField2  = 2
	argusVersionName = "v04.04.05-ov-android"
	argusBeanField9  = 134744640
	argusBeanField21 = 738
	argusDeviceModel = "NX551J"
	argusDeviceCode  = 8196
	argusDeviceFlags = 0x80e0d800

	simon64Rounds    = 72
	simon64KeyWords  = 4
	simon64Expansion = uint64(0x3dc94c3a046d678b)
)

// Argus uses unsigned protobuf varints; Medusa's zigzag writer cannot
// be used.
type argusProto []byte

func (p *argusProto) number(field int, value uint32) {
	*p = binary.AppendUvarint(*p, uint64(field<<3))
	*p = binary.AppendUvarint(*p, uint64(value))
}

func (p *argusProto) blob(field int, data []byte) {
	*p = appendProtoBytes(*p, field, data)
}

// argusBean builds the Argus 551 protobuf bean from spec §5 step 2.
// Field order is part of the wire format — do not reorder.
func argusBean(query string, body []byte, ts, nonce uint32) []byte {
	q, _ := url.ParseQuery(query)
	var bean, counters, device argusProto
	bean.number(1, argusBeanField1)
	bean.number(2, argusBeanField2)
	bean.number(3, nonce)
	for _, f := range []struct {
		field int
		value string
	}{
		{4, firstNonEmpty(q.Get("aid"), "1967")}, {5, q.Get("device_id")},
		{6, playbackLicenseID}, {7, q.Get("version_name")}, {8, argusVersionName},
	} {
		bean.blob(f.field, []byte(f.value))
	}
	bean.number(9, argusBeanField9)
	bean.blob(10, make([]byte, 8))
	bean.number(11, 0)
	bean.number(12, ts<<1)
	bodyMD5 := [16]byte{}
	if len(body) != 0 {
		bodyMD5 = md5.Sum(body)
	}
	bean.blob(13, sm3(bodyMD5[:])[:6])
	queryBytes := []byte(query)
	if len(queryBytes) == 0 {
		queryBytes = make([]byte, 16)
	}
	bean.blob(14, sm3(queryBytes)[:6])
	for _, f := range [][2]uint32{{1, 1}, {2, 1}, {3, 1}, {7, 0xc792eccc}} {
		counters.number(int(f[0]), f[1])
	}
	bean.blob(15, counters)
	bean.blob(16, []byte(q.Get("iid")))
	bean.blob(20, []byte("none"))
	bean.number(21, argusBeanField21)
	device.blob(1, []byte(argusDeviceModel))
	device.number(2, argusDeviceCode)
	device.number(4, argusDeviceFlags)
	bean.blob(23, device)
	bean.number(25, 2)
	return bean
}

// simon64ExpandKey expands the 32-byte sign key into the 72 Simon
// 64/128 round keys (spec §5 step 4). The first four are the key words
// in little-endian order; the rest expand with the z sequence.
func simon64ExpandKey(key []byte) (roundKeys [simon64Rounds]uint64) {
	for i := 0; i < simon64KeyWords; i++ {
		roundKeys[i] = binary.LittleEndian.Uint64(key[i*8:])
	}
	for i := simon64KeyWords; i < len(roundKeys); i++ {
		x := bits.RotateLeft64(roundKeys[i-1], -3) ^ roundKeys[i-3]
		x ^= bits.RotateLeft64(x, -1)
		roundKeys[i] = ^roundKeys[i-4] ^ x ^ ((simon64Expansion >> ((i - simon64KeyWords) % 62)) & 1) ^ 3
	}
	return roundKeys
}

// simon64Encrypt encrypts one 16-byte block in place with the expanded
// round keys (spec §5 step 4). The round function is
// a, b = b, a ^ (rotl(b,1) & rotl(b,8)) ^ rotl(b,2) ^ rk.
func simon64Encrypt(block []byte, roundKeys *[simon64Rounds]uint64) {
	x := binary.LittleEndian.Uint64(block)
	y := binary.LittleEndian.Uint64(block[8:])
	for _, k := range roundKeys {
		x, y = y, x^(bits.RotateLeft64(y, 1)&bits.RotateLeft64(y, 8))^bits.RotateLeft64(y, 2)^k
	}
	binary.LittleEndian.PutUint64(block, x)
	binary.LittleEndian.PutUint64(block[8:], y)
}

// argusFrame wraps Simon ciphertext in the Argus frame (spec §5 step 5):
// mask || ciphertext || tail, XOR everything after the mask with the
// repeating mask, reverse the whole frame, append "ao", PKCS#7 pad.
func argusFrame(ciphertext []byte) []byte {
	mask := unhex(argusMaskHex)
	frame := join(mask, ciphertext, unhex(argusTailHex))
	for i := len(mask); i < len(frame); i++ {
		frame[i] ^= mask[i%len(mask)]
	}
	for i, j := 0, len(frame)-1; i < j; i, j = i+1, j-1 {
		frame[i], frame[j] = frame[j], frame[i]
	}
	return pkcs7(append(frame, 'a', 'o'))
}

func playbackArgus(query string, body []byte, ts, nonce uint32) string {
	roundKeys := simon64ExpandKey(unhex(argusSignKeyHex))
	message := pkcs7(argusBean(query, body, ts, nonce))
	for offset := 0; offset < len(message); offset += 16 {
		simon64Encrypt(message[offset:offset+16], &roundKeys)
	}
	frame := argusFrame(message)
	block, _ := aes.NewCipher(unhex(argusAESKeyHex))
	cipher.NewCBCEncrypter(block, unhex(argusAESIVHex)).CryptBlocks(frame, frame)
	return base64.StdEncoding.EncodeToString(join([]byte{0xf2, 0x81}, frame))
}
