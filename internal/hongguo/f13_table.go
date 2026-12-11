// SPDX-License-Identifier: GPL-3.0-only
package hongguo

import (
	"encoding/binary"
	"math/bits"
)

// Table family (selectors 1, 4, 7, 10, 13), reversed 2026-12-11.
//
// Structure: a Streebog/Kuznyechik-style SPN over eight 64-bit words,
// two MD-style blocks (52-byte input + 0x80 padding, then a length
// block), 10 rounds per block. Each round updates a key schedule K and
// the state, both by LPS: each output word is the XOR of eight table
// lookups, table j indexed by byte j of some source word.
//
// Universal across the five variants:
//   - shift = (64 - ((ts + seed6) & 63)) & 63; initial hash words are
//     all rol64(ts, shift). seed6 is per-variant.
//   - K LPS grouping: Kn[w] = XOR_j T[j][Kbyte[8*((w-j) mod 8)+j]]
//     (Kbyte = big-endian bytes of the K words), then Kn[4] ^=
//     rol64(f13TableRC[round+1], shift).
//   - Feed-forward: Hnew[w] = state[link[w]] ^ Bword[(w+1) mod 8] ^
//     H[w], where link is the variant's low-three-bit table-index
//     permutation.
//   - Final fold: for w in 7,6,5,4, take bytes 1,3,5,6 (little-endian
//     numbering) of H[w]^H[w-4].
//   - Tables 1..7 derive from table 0: T[a+1][pi(x)] =
//     rotr64(T[a][x], seed6), pi(x) = (x &^ 7) | link[x&7].
//
// Per-variant: seed6, the state LPS row matrix rS (state word i takes
// byte j from state word rS[i][j]), the key-word permutation pi
// (state word i XORs Kn[pi[i]], and initial state word i is
// Bword[i] ^ H[pi[i]]), link, and the base table.

type f13TableVariant struct {
	seed6 uint32
	rS    [8][8]uint8
	pi    [8]uint8
	link  [8]uint8
}

var f13TableVariants = map[uint32]f13TableVariant{
	1: {
		seed6: 17,
		rS: [8][8]uint8{
			{0, 5, 1, 6, 4, 2, 7, 3},
			{1, 6, 4, 2, 7, 3, 0, 5},
			{2, 7, 3, 0, 5, 1, 6, 4},
			{3, 0, 5, 1, 6, 4, 2, 7},
			{4, 2, 7, 3, 0, 5, 1, 6},
			{5, 1, 6, 4, 2, 7, 3, 0},
			{6, 4, 2, 7, 3, 0, 5, 1},
			{7, 3, 0, 5, 1, 6, 4, 2},
		},
		pi:   [8]uint8{6, 4, 1, 7, 2, 5, 3, 0},
		link: [8]uint8{1, 5, 0, 3, 7, 2, 4, 6},
	},
	4: {
		seed6: 51,
		rS: [8][8]uint8{
			{0, 5, 4, 1, 3, 2, 6, 7},
			{1, 3, 2, 6, 7, 0, 5, 4},
			{2, 6, 7, 0, 5, 4, 1, 3},
			{3, 2, 6, 7, 0, 5, 4, 1},
			{4, 1, 3, 2, 6, 7, 0, 5},
			{5, 4, 1, 3, 2, 6, 7, 0},
			{6, 7, 0, 5, 4, 1, 3, 2},
			{7, 0, 5, 4, 1, 3, 2, 6},
		},
		pi:   [8]uint8{5, 2, 0, 1, 3, 4, 7, 6},
		link: [8]uint8{5, 0, 7, 6, 2, 3, 1, 4},
	},
	7: {
		seed6: 54,
		rS: [8][8]uint8{
			{0, 5, 1, 4, 3, 7, 2, 6},
			{1, 4, 3, 7, 2, 6, 0, 5},
			{2, 6, 0, 5, 1, 4, 3, 7},
			{3, 7, 2, 6, 0, 5, 1, 4},
			{4, 3, 7, 2, 6, 0, 5, 1},
			{5, 1, 4, 3, 7, 2, 6, 0},
			{6, 0, 5, 1, 4, 3, 7, 2},
			{7, 2, 6, 0, 5, 1, 4, 3},
		},
		pi:   [8]uint8{6, 4, 0, 2, 3, 5, 7, 1},
		link: [8]uint8{1, 5, 0, 6, 2, 7, 3, 4},
	},
	10: {
		seed6: 39,
		rS: [8][8]uint8{
			{0, 2, 6, 5, 4, 7, 1, 3},
			{1, 3, 0, 2, 6, 5, 4, 7},
			{2, 6, 5, 4, 7, 1, 3, 0},
			{3, 0, 2, 6, 5, 4, 7, 1},
			{4, 7, 1, 3, 0, 2, 6, 5},
			{5, 4, 7, 1, 3, 0, 2, 6},
			{6, 5, 4, 7, 1, 3, 0, 2},
			{7, 1, 3, 0, 2, 6, 5, 4},
		},
		pi:   [8]uint8{3, 5, 2, 4, 7, 0, 1, 6},
		link: [8]uint8{3, 1, 7, 4, 5, 6, 2, 0},
	},
	13: {
		seed6: 37,
		rS: [8][8]uint8{
			{0, 2, 4, 7, 3, 5, 1, 6},
			{1, 6, 0, 2, 4, 7, 3, 5},
			{2, 4, 7, 3, 5, 1, 6, 0},
			{3, 5, 1, 6, 0, 2, 4, 7},
			{4, 7, 3, 5, 1, 6, 0, 2},
			{5, 1, 6, 0, 2, 4, 7, 3},
			{6, 0, 2, 4, 7, 3, 5, 1},
			{7, 3, 5, 1, 6, 0, 2, 4},
		},
		pi:   [8]uint8{5, 7, 4, 1, 3, 0, 6, 2},
		link: [8]uint8{2, 0, 6, 1, 5, 3, 7, 4},
	},
}

// Round constants, universal; round r (0-based) uses f13TableRC[r+1]
// rotated left by shift. f13TableRC[0] is present in the SDK constants
// buffer but unused by the rounds.
var f13TableRC = [11]uint64{
	0xc3d7752ed59be6b5, 0xbffa45f65a7aa043, 0xd83926033835deae,
	0x8ff2efd88a1f1946, 0xd1198e8057a78f9, 0x657fb898dd8f38dd,
	0x199c2f08213a910c, 0xff80f6b2ea5220fd, 0x56d8f6441464074,
	0xb123ae897a7037f3, 0x5e8591c6d27f39,
}

// f13TableTables expands the eight lookup tables for a variant from its
// base table. Called per Head; 16 KiB of writes, negligible next to
// the 2560 lookups of the digest itself. A production merge may cache
// the expansion per variant instead.
func f13TableTables(sel uint32) [8][256]uint64 {
	variant := f13TableVariants[sel]
	var t [8][256]uint64
	t[0] = f13TableBase[sel]
	for a := 0; a < 7; a++ {
		for x := 0; x < 256; x++ {
			px := (x &^ 7) | int(variant.link[x&7])
			t[a+1][px] = bits.RotateLeft64(t[a][x], -int(variant.seed6))
		}
	}
	return t
}

func f13TableHead(sel uint32, querySM3 [32]byte, bodyMD5 [16]byte, ts uint32) [16]byte {
	variant := f13TableVariants[sel]
	tables := f13TableTables(sel)
	shift := (64 - ((ts + variant.seed6) & 63)) & 63

	var in [52]byte
	copy(in[:32], querySM3[:])
	copy(in[32:48], bodyMD5[:])
	binary.LittleEndian.PutUint32(in[48:], ts)

	var blocks [2][64]byte
	copy(blocks[0][:], in[:])
	blocks[0][52] = 0x80
	binary.BigEndian.PutUint64(blocks[1][56:], 416)

	var h [8]uint64
	for i := range h {
		h[i] = bits.RotateLeft64(uint64(ts), int(shift))
	}

	for _, block := range blocks {
		var bw [8]uint64
		for i := range bw {
			bw[i] = binary.BigEndian.Uint64(block[i*8:])
		}
		k := h
		var state [64]byte
		for i := 0; i < 8; i++ {
			binary.BigEndian.PutUint64(state[i*8:], bw[i]^h[variant.pi[i]])
		}
		for r := 0; r < 10; r++ {
			var kb [64]byte
			for i := range k {
				binary.BigEndian.PutUint64(kb[i*8:], k[i])
			}
			var kn [8]uint64
			for w := 0; w < 8; w++ {
				var x uint64
				for j := 0; j < 8; j++ {
					x ^= tables[j][kb[8*((w-j)&7)+j]]
				}
				kn[w] = x
			}
			kn[4] ^= bits.RotateLeft64(f13TableRC[r+1], int(shift))
			var sn [8]uint64
			for i := 0; i < 8; i++ {
				var x uint64
				for j := 0; j < 8; j++ {
					x ^= tables[j][state[8*int(variant.rS[i][j])+j]]
				}
				sn[i] = x ^ kn[variant.pi[i]]
			}
			k = kn
			for i := range sn {
				binary.BigEndian.PutUint64(state[i*8:], sn[i])
			}
		}
		var sw [8]uint64
		for i := range sw {
			sw[i] = binary.BigEndian.Uint64(state[i*8:])
		}
		var hn [8]uint64
		for w := 0; w < 8; w++ {
			hn[w] = sw[variant.link[w]] ^ bw[(w+1)&7] ^ h[w]
		}
		h = hn
	}

	var head [16]byte
	n := 0
	for w := 7; w >= 4; w-- {
		x := h[w] ^ h[w-4]
		for _, b := range [4]int{1, 3, 5, 6} {
			head[n] = byte(x >> (8 * b))
			n++
		}
	}
	return head
}
