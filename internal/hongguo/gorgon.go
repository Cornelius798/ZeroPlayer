// SPDX-License-Identifier: GPL-3.0-only
// x-gorgon, legacy and full-mobile, rewritten from the spec
// (~/workspace/scratch/zeroplayer-signing-spec-20261207.md §2).
// Protocol constants are ByteDance wire facts; the implementation is ours.
//
// The two Gorgon variants are deliberately NOT the same code path, and a
// rewrite must not "fix" one to match the other — each quirk is
// server-visible:
//   - Legacy Gorgon (§2.1) runs a 256-byte KSA with an assignment-not-swap
//     quirk: s[i] = s[j], and the j value is never written back. This is
//     not standard RC4; reproducing the quirk is required, it is what the
//     server accepts.
//   - Full-mobile Gorgon (§2.2) uses Go stdlib rc4.NewCipher (real RC4).
//   - The danmaku Gorgon (danmaku_sign.go) uses the same
//     assignment-not-swap KSA as legacy and the same final mixing pass
//     (gorgonMix — the old inline form, Reverse8(...) ^ 0xEB, is the
//     same pass written differently: ^(R ^ 20) = R ^ 0xEB, proven by a
//     throwaway test over 500 random inputs in Phase 2 module 8). Only
//     its keystream pass differs — that stays danmaku-specific.
//
// What IS shared, because the old code had it byte-identical in two
// places: the 8-byte key layout ([0x4a, flags0, 0x16, nonce>>8, 0x47,
// 0x6c, flags1, nonce]) and the final per-byte mixing pass
// (reverse8, rotate-left-4, XOR 20, ascending in place).
//
// Flags are the Medusa field-10 flags, now {0,0} (§7, v1.0.8 clean
// device). Do not reintroduce the old flag bytes.
//
// One preserved behavioural difference, not a bug: legacy binds a nil
// body as 16 zero bytes (signingBodyHash), while full-mobile binds it
// as MD5 of the empty body (md5.Sum). The spec §2.2 says "same shape",
// but the old code differs here and the vectors pin non-nil bodies
// only — keep both as they are.
package hongguo

import (
	"crypto/md5"
	"crypto/rc4"
	"encoding/hex"
	"math/bits"
)

// legacyGorgonSDKCode is the legacy SDK code bound into the legacy
// Gorgon data block (spec §2.1).
const legacyGorgonSDKCode = 67503104

// fullMobileGorgonCode is the 4-byte code bound into the full-mobile
// Gorgon data block in place of the legacy SDK code (spec §2.2).
var fullMobileGorgonCode = []byte{0x00, 0x03, 0x0a, 0x04}

// gorgonKey builds the 8-byte RC4-style key shared by both Gorgon
// variants: [0x4a, flags0, 0x16, nonce>>8, 0x47, 0x6c, flags1, nonce].
func gorgonKey(nonce uint16, flags [2]byte) [8]byte {
	return [8]byte{0x4a, flags[0], 0x16, byte(nonce >> 8), 0x47, 0x6c, flags[1], byte(nonce)}
}

// gorgonSchedule is the 256-byte KSA with the assignment-not-swap quirk
// (spec §2.1): s[i] = s[j], and j is never written back. Shared by the
// legacy Gorgon and the danmaku Gorgon — their old KSA loops were
// byte-identical (j = (j + s[i] + key[i%8]) & 255; s[i] = s[j]).
func gorgonSchedule(key [8]byte) [256]byte {
	var s [256]byte
	for i := range s {
		s[i] = byte(i)
	}
	j := 0
	for i := range s {
		j = (j + int(s[i]) + int(key[i%len(key)])) & 255
		s[i] = s[j]
	}
	return s
}

// gorgonMix is the final per-byte mixing pass shared by the legacy and
// full-mobile Gorgons (spec §2.1): for each byte, mix in the next byte
// (wrapping), reverse the bits, rotate left 4, XOR 20, and invert. It
// runs ascending in place, so the last byte depends on the
// already-transformed first byte — that order must be preserved.
func gorgonMix(data []byte) {
	for i, v := range data {
		next := data[(i+1)%len(data)]
		data[i] = ^(bits.Reverse8(next^bits.RotateLeft8(v, 4)) ^ 20)
	}
}

// gorgonData builds the 20-byte data block both variants bind:
// MD5(query)[:4] || MD5(body)[:4] || 4 zero bytes || code || be32(ts).
// The legacy variant passes signingBodyHash (16 zero bytes for a nil
// body) as bodyHash; full-mobile passes md5.Sum(body).
func gorgonData(query string, bodyHash [16]byte, code []byte, ts uint32) []byte {
	qh := md5.Sum([]byte(query))
	return join(qh[:4], bodyHash[:4], make([]byte, 4), code, be32(ts))
}

// xGorgon is the legacy Gorgon (spec §2.1). Inputs: query string, body
// bytes, ts (seconds), fresh random uint16 per request. Output: hex
// "84 04 <random> <random>>8> 00 00 || data" (26 bytes, 52 hex chars).
func xGorgon(query string, body []byte, ts uint32, random uint16) string {
	data := gorgonData(query, signingBodyHash(body), le32(legacyGorgonSDKCode), ts)
	s := gorgonSchedule(gorgonKey(random, [2]byte{0, 0}))
	j := 0
	for at, v := range data {
		i := at + 1
		x := s[i]
		j += int(x)
		y := s[j&255]
		s[i] = y
		data[at] = v ^ s[(int(y)*2)&255]
	}
	gorgonMix(data)
	return hex.EncodeToString(join([]byte{0x84, 4, byte(random), byte(random >> 8), 0, 0}, data))
}

// sdkGorgon is the current-player SDK Gorgon variant (basicHeaders in
// the WeBox source): assignment-not-swap KSA and legacy keystream like
// xGorgon, but the flags word and SDK code are parameters and the flags
// ride in the header tail. JSON device registration signs with
// flags 0x8144 and SDK code {0,3,10,4}.
func sdkGorgon(query string, body []byte, ts uint32, nonce, flags uint16, sdk [4]byte) string {
	bh := md5.Sum(body)
	data := gorgonData(query, bh, sdk[:], ts)
	s := gorgonSchedule([8]byte{0x4a, byte(flags), 0x16, byte(nonce >> 8), 0x47, 0x6c, byte(flags >> 8), byte(nonce)})
	j := 0
	for at, v := range data {
		i := at + 1
		x := s[i]
		j += int(x)
		y := s[j&255]
		s[i] = y
		data[at] = v ^ s[(int(y)*2)&255]
	}
	gorgonMix(data)
	return hex.EncodeToString(join([]byte{0x84, 4, byte(nonce), byte(nonce >> 8), byte(flags), byte(flags >> 8)}, data))
}

// fullMobileGorgon is the full-mobile Gorgon (spec §2.2). Same shape as
// legacy, but the code is 0x00030a04 and the keystream is real RC4 from
// the standard library — not the assignment-not-swap KSA.
func fullMobileGorgon(query string, body []byte, ts uint32, nonce uint16) string {
	bh := md5.Sum(body)
	data := gorgonData(query, bh, fullMobileGorgonCode, ts)
	key := gorgonKey(nonce, [2]byte{0, 0})
	stream, _ := rc4.NewCipher(key[:])
	stream.XORKeyStream(data, data)
	gorgonMix(data)
	return hex.EncodeToString(join([]byte{0x84, 4, byte(nonce), byte(nonce >> 8), 0, 0}, data))
}
