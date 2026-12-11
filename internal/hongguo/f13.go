// SPDX-License-Identifier: GPL-3.0-only
// F13 — the branch selector and field-13 digest of the Hongguo signing
// protocol (spec §6.1). The 20-byte digest of (query hash, body MD5,
// timestamp) goes into Medusa field 13, and it is also the branch
// selector: the V5 generation implements all 16 variants (f13_full.go,
// f13_table.go), so V5 requests use their natural selector and never
// bump `_rticket`. The legacy generation is a different parameter set
// that still only emits branch 0, so the legacy signer bumps
// `_rticket` until the request lands on branch 0. This file is
// our own implementation, written from the spec; the round table, the
// six legacy seed/row tables and the V5 constants are ByteDance wire
// facts, the implementation is ours.
//
// Shape (spec §6.1):
//
//  1. Raw nibble: a triple IV chain over (query hash, body, timestamp),
//     masked to 4 bits. Legacy accepts only branch 0
//     (`signingBranch`, ≤128 `_rticket` tries in signedAPIRequest); V5
//     implements all 16 raw-nibble variants and never searches.
//     "Branch 12" is a
//     misnomer — 12 is a raw nibble value, not a branch: nibble 12 maps
//     to branch 0 under signingBranch, and to table index 4 below.
//  2. `hashF13Profile`: index = (nibble * 171) >> 9, one of six legacy
//     seeds by index (V5 uses 0x9d4a97c2 and ignores the table — the
//     nibble-12 case lands at index 4 but does NOT use legacy entry
//     0xf5a7adf2); a 128-word expansion; one of six 11-int rows by
//     index (V5 uses its own row); output = 16 bytes + le32(checksum).
//     The checksum processes only the first 12 bytes of the digest;
//     for V5 it gets the 0x20 bit set. Variant 5 does not use this
//     path at all: it takes the MD5-style head in f13_v5.go, dispatched
//     at the top of hashF13Profile.
package hongguo

import (
	"encoding/binary"
	"math/bits"
)

// f13Seed is the IV-chain seed for the raw-nibble computation.
const f13Seed = 0x20230928

// f13ChecksumSeed is the seed of the F13 checksum (signingChecksum).
const f13ChecksumSeed = 0x20220420

// f13LegacySeeds is the per-index seed table for the legacy (non-V5)
// digest. V5 ignores this table and uses f13V5Seed instead.
var f13LegacySeeds = [6]uint32{0xc4a78580, 0xb3c0fd39, 0xc58c5686, 0xc9aa3ba7, 0xf5a7adf2, 0x963c2ed1}

// f13V5Seed is the seed for the V5 digest.
const f13V5Seed = 0x9d4a97c2

// f13LegacyRows is the per-index round table for the legacy digest.
// Each row is {rounds, s1, s2, s3, s4, s5, s6, s7, writeLow, readOld,
// writeHigh}: s1..s7 are state indices feeding the round, writeLow and
// writeHigh are the state slots written, readOld is the slot read before
// the state rotates.
var f13LegacyRows = [6][11]int{
	{101, 5, 7, 6, 3, 2, 1, 0, 5, 4, 3},
	{96, 0, 6, 7, 5, 3, 2, 1, 5, 4, 4},
	{96, 7, 6, 2, 1, 4, 0, 5, 4, 3, 5},
	{99, 3, 6, 2, 4, 5, 1, 0, 0, 7, 6},
	{96, 0, 5, 6, 7, 3, 1, 2, 5, 4, 4},
	{100, 2, 0, 3, 5, 4, 6, 7, 2, 1, 5},
}

// f13V5Row is the round table for the V5 digest (same layout as above).
var f13V5Row = [11]int{96, 1, 3, 4, 0, 6, 5, 2, 0, 7, 7}

// f13Initial is the 8-word starting state of the digest round loop,
// rotated by the timestamp-derived count before use.
var f13Initial = [8]uint32{0x7aba4fc8, 0x67166507, 0x6403fa00, 0x340f512f, 984304912, 3005047866, 2874125293, 2152413264}

// f13Table is the 64-word round table the digest expansion rotates per
// request (spec §6.1 step 1).
var f13Table = [...]uint32{0xebb64faf, 0x7aadcc2, 0xcf3187bf, 0xe01138ff, 0x6d0bfcff, 0x5a30a3be, 0xb41ad638, 0x34180eb8, 0xf233eb6f, 0xb1a584cc, 0xccc30dc7, 0x47d1db51, 0xd55653de, 0x70a84fa1, 0x57473c12, 0xf76f0288, 0x2c077f0a, 0xda0dcad0, 0xfbb86f6c, 0xfdc4cf00, 0x688a020d, 0xe676c6a6, 0x8cd6338b, 0x1a3c8d0e, 0xcce8b06b, 0x6ad0ed0b, 0xa0522717, 0xdc71ac83, 0x2285db71, 0xd5b4dda6, 0x736f8650, 0x6560306c, 0x617ce2a6, 0xe423417e, 0xa40e143, 0x544e4032, 0x88dffb2a, 0x716c1ae0, 0x4c467a88, 0x5b23bb3, 0xe1d0b866, 0xbaa3dcb8, 0xae3374d3, 0xc3381a50, 0x1702f75b, 0xfe6da368, 0xf0b4cf48, 0x4e0ffbb8, 0x72aad10d, 0x26c53a3d, 0xf2bce0f6, 0xb4557581, 0x4a257fdd, 0x8c3182a2, 0xab0b3b86, 0x3d5dfb14, 0x4f103634, 0xd37b52d7, 0x444eff16, 0xeb0a33d1, 0x6ca86f6e, 0x284ba7, 0x8387cfa, 0x5fb37586}

// signingIV is the MD5-compression-style IV chain: each input byte is
// folded into the state, alternating two mixing steps by byte parity —
// even bytes shift the state right 4 / left 6, odd bytes shift it right
// 7 / left 12 and complement the result.
func signingIV(v uint32, data []byte) uint32 {
	for i, b := range data {
		if i&1 == 0 {
			v = (v >> 4) ^ v ^ (v << 6) ^ uint32(b)
		} else {
			v = ^((v >> 7) ^ v ^ (uint32(b) | (v << 12)))
		}
	}
	return v
}

// f13RawNibble is the 4-bit branch selector: the IV chain over the query
// hash, the body hash and the little-endian timestamp, masked to a
// nibble. (f13V5Variant in f13_v5.go computes the same nibble for the
// V5 entry point; it is left as-is because that file is the verbatim
// variant-5 port.)
func f13RawNibble(q, body []byte, ts uint32) uint32 {
	return signingIV(signingIV(signingIV(f13Seed, q), body), le32(ts)) & 15
}

// signingBranch maps the raw nibble to a branch in {0,1,2}. Only branch
// 0 is implemented, so the legacy signer retries _rticket until the
// branch is 0.
func signingBranch(q, body []byte, ts uint32) uint32 {
	low := f13RawNibble(q, body, ts)
	return low - ((low*171)>>9)*3
}

// signingChecksum is the F13 checksum: it processes only the first 12
// bytes of the 16-byte digest. This is the F13 checksum, not the Medusa
// packed check word in spec §4.1 step 6.
func signingChecksum(data []byte) uint32 {
	v := uint32(f13ChecksumSeed)
	for i := 0; i < 12; i++ {
		if i&1 == 0 {
			v = uint32(data[i]) ^ (v << 7) ^ (v >> 3) ^ v
		} else {
			v = ^(uint32(data[i]) | (v << 11)) ^ (v >> 5) ^ v
		}
	}
	return (v | 4) ^ 0x1000000
}

// Only branch 0 is emitted: signedRequest searches _rticket before signing.
func hashF13(q, body []byte, ts uint32) []byte {
	return hashF13Profile(q, body, ts, false)
}

// hashF13Profile is the field-13 digest: 16 bytes plus a little-endian
// checksum word. For V5, variant 5 takes the MD5-style head in
// f13_v5.go, variant 12 takes the SHA-style path below (keeping its
// long-standing tail), and every other variant takes f13V5HeadFull
// (f13_full.go) with the SDK tail.
func hashF13Profile(q, body []byte, ts uint32, v5 bool) []byte {
	nibble := f13RawNibble(q, body, ts)
	if v5 && nibble == 5 {
		var qh [32]byte
		var bh [16]byte
		copy(qh[:], q)
		copy(bh[:], body)
		head := f13V5HeadMD5(qh, bh, ts)
		return join(head[:], f13V5Tail(head))
	}
	if v5 && nibble != 12 {
		head := f13V5HeadFull(nibble, q, body, ts)
		return join(head[:], f13V5Tail(head))
	}

	// index selects the seed and the round row; V5 uses its own seed
	// and row and ignores the legacy tables.
	index := (nibble * 171) >> 9
	seed := f13LegacySeeds[index]
	row := f13LegacyRows[index]
	if v5 {
		seed = f13V5Seed
		row = f13V5Row
	}
	count2 := seed + ts

	// 64-word round table, each word rotated by the timestamp-derived
	// count.
	var tt [64]uint32
	for i, w := range f13Table {
		tt[i] = bits.RotateLeft32(w, -int((count2+1)&31))
	}

	// 4-byte pad from fixed nibbles, rotated by the count, then the
	// 128-word message schedule: query hash || body MD5 || timestamp ||
	// pad || the 8-byte length tail (52 bytes = 0x1a0 bits).
	pad := make([]byte, 4)
	for i, v := range []uint32{0xfa, 0x45, 0x61, 0xd7} {
		pad[i] = byte((v | v<<8) >> ((count2 + 2) & 7))
	}
	data := join(q, body, le32(ts), pad, unhex("00000000000001a0"))
	var di [128]uint32
	for i := 0; i < 16; i++ {
		di[i] = binary.BigEndian.Uint32(data[i*4:])
	}
	for i := 0; i < 112; i++ {
		d1, d14 := di[i+1], di[i+14]
		r1 := bits.RotateLeft32(d1, 14) ^ bits.RotateLeft32(d1, 25) ^ (d1 >> 3)
		r2 := bits.RotateLeft32(d14, 13) ^ bits.RotateLeft32(d14, 15) ^ (d14 >> 10)
		di[i+16] = di[i] + di[i+9] + r1 + r2
	}

	// Starting state, rotated by the count; the round loop below works
	// on a copy so the original stays for the final feed-forward.
	initial := f13Initial
	for i := range initial {
		initial[i] = bits.RotateLeft32(initial[i], -int(count2&31))
	}
	rounds, s1, s2, s3, s4, s5, s6, s7 := row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7]
	writeLow, readOld, writeHigh := row[8], row[9], row[10]
	d := initial
	for i := 0; i < rounds; i++ {
		base := seed + uint32(i)
		n1 := ((d[s3] ^ d[s4]) & d[s1]) ^ d[s3]
		n2 := bits.RotateLeft32(d[s1], 26) ^ bits.RotateLeft32(d[s1], 21) ^ bits.RotateLeft32(d[s1], 7)
		n4 := di[base&127] + n1 + n2 + tt[base&63] + d[s5]
		n5 := bits.RotateLeft32(d[s2], 30) ^ bits.RotateLeft32(d[s2], 19) ^ bits.RotateLeft32(d[s2], 10)
		n6 := (d[s2] & d[s6]) | ((d[s2] | d[s6]) & d[s7])
		old := d[readOld]
		d = [8]uint32{d[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6]}
		d[writeHigh] = n5 + n6 + n4
		d[writeLow] = old + n4
	}

	// Feed-forward, then fold the two 16-byte halves together.
	var out []byte
	for i := range d {
		out = append(out, be32(d[i]+initial[i])...)
	}
	for i := 0; i < 16; i++ {
		out[i] ^= out[i+16]
	}
	check := signingChecksum(out[:16])
	if v5 {
		check |= 0x20
	}
	return join(out[:16], le32(check))
}
