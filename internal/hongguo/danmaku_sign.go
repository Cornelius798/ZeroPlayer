// SPDX-License-Identifier: GPL-3.0-only
// Comment (danmaku) signing — the comment API's own X-Gorgon, X-Ladon
// and X-Argus, unlike playback's. Ported from jackotom/hongguo-drama
// src/native/danmaku-sign.js, itself adapted from dawei233/hongguo-drama
// (commit c884fab6c6e36ad38173e251738b9b35f958383f) and nas-backend's
// danmaku.py. Rewritten from the spec (§2, §3, §5, §8) in Phase 2
// module 8; the wire output is unchanged.
//
// One 11-byte nonce drives all three headers (danmaku.go draws it fresh
// per request — no random is taken here, so signing is deterministic
// given the nonce):
//
//	nonce[0:2]  -> Gorgon (head bytes + KSA key)
//	nonce[2:6]  -> Ladon  (salt prefix, also sent in the clear)
//	nonce[6:11] -> Argus  (bean field 3 + nested field 15)
//
// What is shared with playback, because the constructions are
// byte-identical there: the assignment-not-swap KSA (gorgonSchedule,
// spec §2.1) and the final Gorgon mixing pass (gorgonMix — the old
// inline form, Reverse8(...) ^ 0xEB, is the same pass written
// differently: ^(R ^ 20) = R ^ 0xEB, proven by a throwaway test over
// 500 random inputs before this rewrite); the 34-word ARX schedule
// (arxSchedule, spec §3); the Simon 64/128 key expansion and block
// encryption (simon64ExpandKey / simon64Encrypt, spec §5 step 4).
// What stays danmaku-specific: the Gorgon keystream pass, the Ladon
// message ("<ts>-1611921764-3019"), the Argus bean fields, the Argus
// key derivation (SM3), and the Argus frame (8-byte mask, no tail,
// container wrap, AES-CBC with an MD5-derived key/IV).
//
// testdata/danmaku-sign-vectors.json pins all three headers byte for
// byte (TestCommentSigningVectors); what looks like a slip below (the
// key schedule assigning rather than swapping) is what the server
// accepts.
package hongguo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"net/url"
	"strconv"
)

// commentNonceSize is the random bytes a signature takes: [0:2] go to the
// Gorgon, [2:6] to the Ladon and [6:11] to the Argus.
const commentNonceSize = 11

func commentQuery(stampMs int64, deviceID, installID string) string {
	q := url.Values{}
	for k, v := range map[string]string{
		"aid": "8662", "app_name": "novelread", "version_code": "73532", "version_name": "7.3.5.32",
		"manifest_version_code": "73532", "update_version_code": "73532", "channel": "update_64",
		"device_platform": "android", "os": "android", "ssmix": "a", "device_type": "25053RT47C",
		"device_brand": "Redmi", "language": "zh", "os_api": "36", "os_version": "16",
		"resolution": "1280*2772", "dpi": "520", "ac": "wifi",
	} {
		q.Set(k, v)
	}
	q.Set("device_id", deviceID)
	q.Set("iid", installID)
	q.Set("_rticket", strconv.FormatInt(stampMs, 10))
	return q.Encode() // sorted, as Python's urlencode of the sorted pairs
}

func commentHeaders(rawQuery string, stamp int64, nonce []byte) map[string]string {
	return map[string]string{
		"X-Gorgon":        commentGorgon(rawQuery, stamp, nonce),
		"X-Khronos":       strconv.FormatInt(stamp, 10),
		"X-SS-Req-Ticket": strconv.FormatInt(stamp*1000, 10),
		"X-SS-STUB":       "",
		"X-Argus":         commentArgus(rawQuery, stamp, nonce),
		"X-Ladon":         commentLadon("8662", stamp, nonce[2:6]),
	}
}

func le64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

// commentGorgon is the danmaku Gorgon (spec §2.1 shape, danmaku seed):
// head bytes from nonce[0:2]; seed = MD5(query)[:4] || 8 zero bytes ||
// {0, 1, 7, 4} || be32(stamp); the assignment-not-swap KSA
// (gorgonSchedule) keyed by [0x4A, 0x00, 0x16, head3, 0x47, 0x6C, 0x00,
// head2]; then the danmaku keystream pass and the shared final mixing
// pass (gorgonMix). Output: hex "84 04 <head2> <head3> 00 00 || seed".
func commentGorgon(rawQuery string, stamp int64, nonce []byte) string {
	head2 := byte(((int(nonce[0]) % 7) + 1) << 5)
	head3 := 0xE0 | nonce[1]&0x0F
	seed := make([]byte, 20)
	digest := md5.Sum([]byte(rawQuery))
	copy(seed, digest[:4])
	copy(seed[12:], []byte{0, 1, 7, 4})
	binary.BigEndian.PutUint32(seed[16:], uint32(stamp))
	box := gorgonSchedule([8]byte{0x4A, 0x00, 0x16, head3, 0x47, 0x6C, 0x00, head2})
	commentGorgonKeystream(box, seed)
	gorgonMix(seed)
	return hex.EncodeToString(append([]byte{0x84, 0x04, head2, head3, 0, 0}, seed...))
}

// commentGorgonKeystream runs the danmaku Gorgon keystream over the seed
// in place. Same assignment-not-swap KSA state as legacy (the schedule
// already carries the quirk), but a different keystream from legacy:
// the box index is (box[i]+box[j]) & 0xFF, not (y*2) & 0xFF — keep it.
func commentGorgonKeystream(box [256]byte, seed []byte) {
	j := 0
	for off := 0; off < len(seed); off++ {
		i := (off + 1) & 0xFF
		j = (j + int(box[i])) & 0xFF
		box[i] = box[j]
		seed[off] ^= box[(int(box[i])+int(box[j]))&0xFF]
	}
}

// commentLadon is the danmaku Ladon (spec §3.2 shape): key = hex of
// MD5(prefix || aid) as ASCII; 34-word ARX schedule with second
// rotation 3; message = PKCS#7("<stamp>-1611921764-3019") — the licence
// and the trailing "3019" are the danmaku constants, not playback's
// aid. Output: base64(prefix || ciphertext); the prefix is sent in the
// clear as the salt.
func commentLadon(aid string, stamp int64, prefix []byte) string {
	sum := md5.Sum(append(append([]byte(nil), prefix...), aid...))
	key := []byte(hex.EncodeToString(sum[:]))
	schedule := arxSchedule(key, 3)
	data := pkcs7([]byte(strconv.FormatInt(stamp, 10) + "-1611921764-3019"))
	for off := 0; off < len(data); off += 16 {
		commentLadonBlock(data[off:off+16], &schedule)
	}
	return base64.StdEncoding.EncodeToString(append(append([]byte(nil), prefix...), data...))
}

// commentLadonBlock encrypts one 16-byte block in place with the Ladon
// ARX rounds (spec §3.2): b = (a + rotr8(b)) ^ k; a = rotl3(a) ^ b.
// Same round as playbackLadon (argus.go) — kept as a danmaku-local
// helper so this module does not touch playback code.
func commentLadonBlock(block []byte, schedule *[35]uint64) {
	bl, br := le64(block), le64(block[8:])
	for _, k := range schedule[:arxScheduleRounds] {
		br = k ^ (bl + bits.RotateLeft64(br, -8))
		bl = br ^ bits.RotateLeft64(bl, 3)
	}
	binary.LittleEndian.PutUint64(block, bl)
	binary.LittleEndian.PutUint64(block[8:], br)
}

var argusKey = unhex("ac1adaae95a7af94a5114ab3b3a97dd80050aa0a39314c40528caec95256c28c")

// commentArgusKeySalt is mixed between the two copies of the key in the
// SM3 key derivation below.
var commentArgusKeySalt = []byte{0x3C, 0xCC, 0x56, 0x7B}

// commentArgusMask is the 8-byte mask (the 4-byte pattern 0xD0 0x4F
// 0xFD 0xFF, twice) XORed over the Simon ciphertext and prepended to
// the reversed frame.
var commentArgusMask = []byte{0xD0, 0x4F, 0xFD, 0xFF, 0xD0, 0x4F, 0xFD, 0xFF}

// commentArgusContainerPrefix / commentArgusContainerSuffix wrap the
// reversed frame before the AES layer.
var commentArgusContainerPrefix = []byte{0xA6, 0xE7, 0x83, 0xEE, 0x70, 0x01, 0x10, 0x09, 0x18}
var commentArgusContainerSuffix = []byte{0x56, 0x7B}

// commentArgus is the danmaku Argus: a protobuf bean (plain varints),
// Simon 64/128 with an SM3-derived key, then the danmaku frame. It
// shares the Simon primitive with playback Argus 551 (argus551.go) but
// nothing else — different bean, different key, different frame.
func commentArgus(rawQuery string, stamp int64, nonce []byte) string {
	roundKeys := simon64ExpandKey(commentArgusKey())
	data := pkcs7(commentArgusBean(rawQuery, stamp, nonce))
	for off := 0; off < len(data); off += 16 {
		simon64Encrypt(data[off:off+16], &roundKeys)
	}
	return commentArgusEnvelope(data)
}

// commentArgusKey derives the 32-byte Simon key: SM3(argusKey || salt
// || argusKey). The key is fixed per install — only the bean's nonce
// fields vary per request.
func commentArgusKey() []byte {
	return sm3(join(argusKey, commentArgusKeySalt, argusKey))
}

// commentArgusBean builds the danmaku Argus protobuf bean (plain
// varints, not zig-zag). Field order is part of the wire format — do
// not reorder. Fields: 1 = 0x20200929<<1, 2 = 2, 3 = le32(nonce[6:10]),
// 4 = "3019", 6 = licence "1611921764", 7 = "6.8.1.32",
// 8 = "v04.07.01-ml-android", 9 = 135135744, 10 = eight zero bytes,
// 12 = stamp<<1, 13 = SM3(16 zero bytes)[:6], 14 = SM3(query)[:6],
// 15 = nested {1: 2+(nonce[10]%49)*2, 2: 1388734, 3: 1388734,
// 4: 1388734}, 20 = "none", 21 = 738.
func commentArgusBean(rawQuery string, stamp int64, nonce []byte) []byte {
	var out []byte
	varint := func(field int, v uint64) {
		out = binary.AppendUvarint(out, uint64(field)*8)
		out = binary.AppendUvarint(out, v)
	}
	field := func(field int, b []byte) {
		out = binary.AppendUvarint(out, uint64(field)*8+2)
		out = binary.AppendUvarint(out, uint64(len(b)))
		out = append(out, b...)
	}
	varint(1, 0x20200929*2)
	varint(2, 2)
	varint(3, uint64(binary.LittleEndian.Uint32(nonce[6:10])))
	field(4, []byte("3019"))
	field(6, []byte("1611921764"))
	field(7, []byte("6.8.1.32"))
	field(8, []byte("v04.07.01-ml-android"))
	varint(9, 135135744)
	field(10, make([]byte, 8))
	varint(12, uint64(stamp)*2)
	field(13, sm3(make([]byte, 16))[:6])
	field(14, sm3([]byte(rawQuery))[:6])
	nested := []byte{0x08, byte(2 + (int(nonce[10])%49)*2)}
	for _, f := range []uint64{2, 3, 4} {
		nested = binary.AppendUvarint(nested, f*8)
		nested = binary.AppendUvarint(nested, 1388734)
	}
	field(15, nested)
	field(20, []byte("none"))
	varint(21, 738)
	return out
}

// commentArgusEnvelope wraps Simon ciphertext in the danmaku Argus
// frame: XOR every byte with the repeating mask, prepend the mask,
// reverse the whole frame, wrap in the container, PKCS#7 pad,
// AES-128-CBC encrypt with MD5-derived key/IV (key MD5(argusKey[:16]),
// IV MD5(argusKey[16:])), and base64 with the 0x3C 0xCC prefix.
func commentArgusEnvelope(ciphertext []byte) string {
	mask := commentArgusMask
	for i := range ciphertext {
		ciphertext[i] ^= mask[i%len(mask)]
	}
	frame := join(mask, ciphertext)
	for i, j := 0, len(frame)-1; i < j; i, j = i+1, j-1 {
		frame[i], frame[j] = frame[j], frame[i]
	}
	container := pkcs7(join(commentArgusContainerPrefix, frame, commentArgusContainerSuffix))
	k, iv := md5.Sum(argusKey[:16]), md5.Sum(argusKey[16:])
	block, _ := aes.NewCipher(k[:])
	enc := make([]byte, len(container))
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(enc, container) // already whole blocks: no more padding
	return base64.StdEncoding.EncodeToString(append([]byte{0x3C, 0xCC}, enc...))
}
