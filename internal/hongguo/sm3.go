// SPDX-License-Identifier: GPL-3.0-only
// SM3 hash (GB/T 32905-2016), implemented from the published standard.
// Used by Medusa's query and envelope hashes, Argus bean fields 13/14,
// and danmaku Argus key derivation. This is our own implementation of the
// standard: the IV, round constants and Boolean/permutation functions below
// are the standard's values, not copied from any other project's code.
// Protocol constants are ByteDance wire facts; the implementation is ours.
//
// Standard summary (GB/T 32905-2016, section 5):
//   - 256-bit digest, 512-bit blocks, big-endian words.
//   - Initial value V0, 64 rounds, T_j = 0x79cc4519 (j = 0..15) and
//     0x7a879d8a (j = 16..63).
//   - FF_j / GG_j are the round Boolean functions, P0 / P1 the permutations.
//   - Padding: one 0x80 byte, zero bytes until length is 56 mod 64, then
//     the 64-bit big-endian bit length.
package hongguo

import (
	"encoding/binary"
	"math/bits"
)

// sm3InitialValue is the standard IV (GB/T 32905-2016, Table 1).
var sm3InitialValue = [8]uint32{
	0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
	0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
}

// sm3RoundConstant returns T_j: 0x79cc4519 for rounds 0-15, 0x7a879d8a for
// rounds 16-63 (GB/T 32905-2016, section 5.3.1).
func sm3RoundConstant(j int) uint32 {
	if j < 16 {
		return 0x79cc4519
	}
	return 0x7a879d8a
}

// sm3FF is the round Boolean function FF_j (section 5.3.2).
func sm3FF(x, y, z uint32, j int) uint32 {
	if j < 16 {
		return x ^ y ^ z
	}
	return (x & y) | (x & z) | (y & z)
}

// sm3GG is the round Boolean function GG_j (section 5.3.2).
func sm3GG(x, y, z uint32, j int) uint32 {
	if j < 16 {
		return x ^ y ^ z
	}
	return (x & y) | (^x & z)
}

// sm3P0 is the permutation P0(X) = X ^ ROTL(X, 9) ^ ROTL(X, 17).
func sm3P0(x uint32) uint32 {
	return x ^ bits.RotateLeft32(x, 9) ^ bits.RotateLeft32(x, 17)
}

// sm3P1 is the permutation P1(X) = X ^ ROTL(X, 15) ^ ROTL(X, 23).
func sm3P1(x uint32) uint32 {
	return x ^ bits.RotateLeft32(x, 15) ^ bits.RotateLeft32(x, 23)
}

// sm3Expand expands one 512-bit block into the 68-word message schedule W
// and the 64-word derived schedule W' (W'[j] = W[j] ^ W[j+4]).
// Expansion (section 5.3.1): for j = 16..67,
// W[j] = P1(W[j-16] ^ W[j-9] ^ ROTL(W[j-3], 15)) ^ ROTL(W[j-13], 7) ^ W[j-6].
func sm3Expand(block []byte) (w [68]uint32, wp [64]uint32) {
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[i*4:])
	}
	for j := 16; j < 68; j++ {
		w[j] = sm3P1(w[j-16]^w[j-9]^bits.RotateLeft32(w[j-3], 15)) ^
			bits.RotateLeft32(w[j-13], 7) ^ w[j-6]
	}
	for j := 0; j < 64; j++ {
		wp[j] = w[j] ^ w[j+4]
	}
	return w, wp
}

// sm3Compress runs the 64-round compression function (section 5.3.2) on one
// block, updating the chaining value v in place.
func sm3Compress(v *[8]uint32, w [68]uint32, wp [64]uint32) {
	a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
	for j := 0; j < 64; j++ {
		ss1 := bits.RotateLeft32(bits.RotateLeft32(a, 12)+e+bits.RotateLeft32(sm3RoundConstant(j), j), 7)
		ss2 := ss1 ^ bits.RotateLeft32(a, 12)
		tt1 := sm3FF(a, b, c, j) + d + ss2 + wp[j]
		tt2 := sm3GG(e, f, g, j) + h + ss1 + w[j]
		d = c
		c = bits.RotateLeft32(b, 9)
		b = a
		a = tt1
		h = g
		g = bits.RotateLeft32(f, 19)
		f = e
		e = sm3P0(tt2)
	}
	for i, x := range [8]uint32{a, b, c, d, e, f, g, h} {
		v[i] ^= x
	}
}

// sm3Pad appends the standard padding (section 5.2): a 0x80 byte, zero
// bytes until the length is 56 mod 64, then the 64-bit big-endian bit
// length of the original message.
func sm3Pad(data []byte) []byte {
	padded := make([]byte, 0, (len(data)/64+2)*64)
	padded = append(padded, data...)
	padded = append(padded, 0x80)
	for len(padded)%64 != 56 {
		padded = append(padded, 0)
	}
	padded = binary.BigEndian.AppendUint64(padded, uint64(len(data))*8)
	return padded
}

// sm3 returns the 32-byte SM3 digest of data (GB/T 32905-2016).
// Same signature and behaviour as before; callers do not change.
func sm3(data []byte) []byte {
	v := sm3InitialValue
	padded := sm3Pad(data)
	for at := 0; at < len(padded); at += 64 {
		w, wp := sm3Expand(padded[at : at+64])
		sm3Compress(&v, w, wp)
	}
	var out []byte
	for _, x := range v {
		out = binary.BigEndian.AppendUint32(out, x)
	}
	return out
}
