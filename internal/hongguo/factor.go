// SPDX-License-Identifier: GPL-3.0-only
// factor — the current-player thirdHead/factor field-13 proof, kept as
// the second signing path behind F13 (handbook §2.6). It computes the
// same 20-byte Medusa field-13 digest slot as hashF13Profile, but with
// the factor compression: only selectors divisible by 3 (0/3/6/9/12/15,
// the SHA family) have a factor round body, so the caller bumps
// `_rticket` until the request lands on one. The initial state and
// round table are the same wire constants F13 uses (f13Initial /
// f13Table, verified identical); the implementation is ours.
//
// Verified live 2026-12-11: filled into the full-mobile V5 envelope on
// POST /novel/player/video_model/v1/, the real server accepted factor
// proofs on 3/3 episodes and all 6 selectors, and a one-bit-corrupted
// proof returned empty 3/3 — the server really validates this proof.
// It is wired only as a last-resort fallback (tryFactorPlaybackRoute
// in play.go); the main signature stays F13.
package hongguo

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

var errFactorArgument = errors.New("factor: invalid input or selector")

// factorPadding is the 4-byte pad written after the 52-byte input,
// bit-rotated by the request rotation before use.
var factorPadding = [4]byte{0xfa, 0x45, 0x61, 0xd7}

type factorSpec struct {
	start  int
	rounds int
}

// factorSpecs is indexed by selector/3 for selectors 0,3,6,9,12,15:
// where in the expanded word schedule the round loop starts, and how
// many rounds it runs.
var factorSpecs = [6]factorSpec{
	{start: 15, rounds: 100}, // selector 0
	{start: 13, rounds: 96},  // selector 3
	{start: 62, rounds: 94},  // selector 6
	{start: 79, rounds: 97},  // selector 9
	{start: 66, rounds: 96},  // selector 12
	{start: 127, rounds: 99}, // selector 15
}

func factorRotR(x uint32, n uint32) uint32 {
	return bits.RotateLeft32(x, -int(n&31))
}

func factorSigma0(x uint32) uint32 {
	return factorRotR(x, 7) ^ factorRotR(x, 18) ^ (x >> 3)
}

func factorSigma1(x uint32) uint32 {
	return factorRotR(x, 17) ^ factorRotR(x, 19) ^ (x >> 10)
}

func factorBigSigma0(x uint32) uint32 {
	return factorRotR(x, 2) ^ factorRotR(x, 13) ^ factorRotR(x, 22)
}

func factorBigSigma1(x uint32) uint32 {
	return factorRotR(x, 6) ^ factorRotR(x, 11) ^ factorRotR(x, 25)
}

// factorChoose is x ? y : z in the form the protocol uses.
func factorChoose(x, y, z uint32) uint32 {
	return z ^ (x & (y ^ z))
}

func factorMajority(x, y, z uint32) uint32 {
	return (x & y) | ((y | x) & z)
}

// factorProof computes the 20-byte factor digest for a 52-byte input
// (SM3(query) || MD5(body) || le32(ts) in the signing protocol).
// selector must be one of 0, 3, 6, 9, 12, 15 — the same nibble
// f13RawNibble computes for the request; other selectors have no
// factor round body and are rejected.
func factorProof(input []byte, timestamp uint32, selector int) ([20]byte, error) {
	var out [20]byte
	if len(input) != 52 || selector < 0 || selector > 15 || selector%3 != 0 {
		return out, errFactorArgument
	}
	spec := factorSpecs[selector/3]
	rotation := timestamp + uint32(spec.start) - 15 + 0xee47628f

	var ini [8]uint32
	for i, word := range f13Initial {
		ini[i] = factorRotR(word, rotation)
	}
	var table [64]uint32
	for i, word := range f13Table {
		table[i] = factorRotR(word, rotation+1)
	}

	var block [64]byte
	copy(block[:], input)
	shift := (rotation + 2) & 7
	for i, b := range factorPadding {
		block[52+i] = byte(b>>shift | b<<((8-shift)&7))
	}
	block[62] = 1
	block[63] = 0xa0

	var w [128]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[i*4:])
	}
	for i := 16; i < len(w); i++ {
		w[i] = w[i-16] + factorSigma0(w[i-15]) + w[i-7] + factorSigma1(w[i-2])
	}

	v := ini
	for i := 0; i < spec.rounds; i++ {
		a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
		kw := table[(spec.start+i)&63] + w[(spec.start+i)&127]
		switch selector {
		case 0:
			z := kw + factorChoose(e, f, c) + factorBigSigma1(e) + g
			v = [8]uint32{z + h, a, b, c, d, e, f, factorMajority(a, b, d) + factorBigSigma0(a) + z}
		case 3:
			z := kw + factorChoose(a, c, h) + factorBigSigma1(a) + b
			v = [8]uint32{h, a, factorMajority(f, d, g) + factorBigSigma0(f) + z, c, d, z + e, f, g}
		case 6:
			z := kw + factorChoose(d, b, a) + factorBigSigma1(d) + c
			v = [8]uint32{h, a, b, factorMajority(h, g, f) + factorBigSigma0(h) + z, d, z + e, f, g}
		case 9:
			z := kw + factorChoose(c, f, b) + factorBigSigma1(c) + d
			v = [8]uint32{h, z + a, b, c, factorMajority(g, h, e) + factorBigSigma0(g) + z, e, f, g}
		case 12:
			z := kw + factorChoose(b, a, e) + factorBigSigma1(b) + g
			v = [8]uint32{z + h, a, b, c, d, e, f, factorMajority(d, f, c) + factorBigSigma0(d) + z}
		case 15:
			z := kw + factorChoose(b, d, a) + factorBigSigma1(b) + f
			v = [8]uint32{h, a, b, c, d, z + e, factorMajority(g, c, h) + factorBigSigma0(g) + z, g}
		}
	}

	var digest [32]byte
	for i := range ini {
		binary.BigEndian.PutUint32(digest[i*4:], ini[i]+v[i])
	}
	for i := 0; i < 16; i++ {
		out[i] = digest[i] ^ digest[i+16]
	}

	// Tail: APHash-variant over the first 8 bytes, same seed and shape
	// as signingChecksum but 8 bytes and the 0x24 mask / 0x01000000 bit.
	state := uint32(f13ChecksumSeed)
	for i := 0; i < 8; i++ {
		if i&1 == 0 {
			state = state ^ (state << 7) ^ uint32(out[i]) ^ (state >> 3)
		} else {
			state = ^(state ^ ((state << 11) | uint32(out[i])) ^ (state >> 5))
		}
	}
	binary.LittleEndian.PutUint32(out[16:], (state&^0x24)^0x01000000)
	return out, nil
}
