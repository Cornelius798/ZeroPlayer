// THL portable signer, ported to Go (test-only second implementation).
//
// This file is a from-scratch Go re-implementation of the THL portable
// signer (never88gone/THLRedGuo, embedded in sunnysky123/hongguo-web as
// core/thl-sign.js, GPL-3.0-only), written from the BEHAVIOUR documented
// in ~/workspace/scratch/hongguo-vectors-diff-20261208/REPORT.md §2 —
// the field layout, constants, and algorithm steps observed by running
// the original as a black-box oracle. No THL code was copied: the Go
// below reuses this package's own primitives (proto, gorgon helpers,
// medusaHashSeed/medusaTransform/medusaCheck/medusaPrefix, SM3) and
// only the THL-specific constants, field layout, and the three F13
// heads are new. The seal is spelled out rather than calling
// medusaSeal because THL's message is short (179 bytes packed) and the
// production carrier's bit-plane repack assumes >= 248 bytes — see
// the multi-plane note on thlCarrierPlanes.
//
// What was found while porting (see THL-PORT.md for the full analysis):
//   - THL's signing material, magic, license ("646637794"), SDK version
//     ("v04.10.03-ml-android") and SDK code (67764992) are byte-identical
//     to our own V5 profile constants; its AES-V3 carrier profiles
//     (initials + sbox SHA-256s) match our V5 carrier exactly; its
//     head byte is rawChecksum(material)&255 = 0xca, our V5 head byte.
//   - Its hash/seed derivation (Zi) is our medusaHashSeed and its
//     message mixing (Xi) is our xmxor, byte-for-byte.
//   - What differs from our production code, deliberately:
//     medusa message has only fields 1,2,3,4,5,6,8,9,10,12,13,14,15,17
//     (no env/state, no field 7/16/19/20/21/23/24); field-15 counters
//     are (counter,694367,694367,694367); gorgon uses key flags
//     {0x40,0x01}, code 67764992 and header flag bytes {0x40,0x01};
//     field 13 uses THL's own F13 heads (PublicSha/PublicMd5Zi/thirdHead)
//     with an 8-byte clear-bits check word, not our signingChecksum.
//   - x-ladon/x-argus are 4-byte epoch placeholders and are NOT ported:
//     they validate nothing.
//   - The production carrier panics on packed messages shorter than
//     248 bytes (aesV3.encrypt indexes source[0:248]); THL's short
//     message needs the multi-plane extract/embed. Production messages
//     are always long, so this cannot trigger in production — it is
//     reported as a finding, not fixed here.
//
// Oracle data: the THL outputs below were produced by running the
// original signer in Node with deterministic entropy stubs
// (Math.random and globalThis.crypto.getRandomValues stubbed to fixed
// streams, /tmp/js-harness/run-thl-deterministic.js). The randoms
// listed per group are the exact values the stubs returned, so the Go
// port replays them 1:1. Counters are 1,2,3 (one process, sequential
// sign calls, sequence starts at 1).
package hongguo

import (
	"crypto/md5"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"testing"
)

// thlOracleGroup is one fixed input + the THL outputs recorded for it.
type thlOracleGroup struct {
	name string
	// inputs
	query    string
	body     []byte // nil = null body
	ts       uint32
	counter  int // THL field-15 counter (sequence, starts at 1)
	randoms  [3]uint32
	gorgonR  uint16
	deviceID string
	// THL outputs (recorded)
	medusa string // full x-medusa, base64
	gorgon string // full x-gorgon, hex
}

var thlOracleGroups = []thlOracleGroup{
	{
		name:  "g1-branch0",
		query: "aid=1967&device_id=7000000000000000001&iid=7000000000000000002&version_name=6.5.1.32&ts=1700000000",
		body:  nil, ts: 1700000000, counter: 1,
		randoms:  [3]uint32{0x097c6f62, 0x38ab9e91, 0x67dacdc0},
		gorgonR:  40503,
		deviceID: "7000000000000000001",
		medusa:   "BfFTZS26HK9JhF4mP0T9SSKcnzORngABUIrg3fpvgOoJGPtLqbpFn18hPDUOp8HTW6yJptfDEy3wKdvkKaVizd9hPxDLDQaZ1XQj9D2RZgRDbyDZays5UGqJsmvG5HbmIAko4/n78mDT7EE3Aror1RJW4CxlYBgx3GDlf0WEHsNogTNp4U/kryA9lbtlNCXo2XRx4wrF9MYU94LwHqQ6R5GuGHRiX+ZXipav9Dppmxzeg5oEbdIDWCJmWrGIKF4k/enf+qdtf/qmaas4",
		gorgon:   "8404379e40017ac8aa53a49fdab6b8d0241775d61978f9f00d98",
	},
	{
		name:  "g2-branch2",
		query: "aid=1967&device_id=7000000000000000001&iid=7000000000000000002&version_name=6.5.1.32&ts=1700000001&x=abc",
		body:  []byte(`{"a":1}`), ts: 1700000001, counter: 2,
		randoms:  [3]uint32{0x1609fcef, 0x45382b1e, 0x74675a4d},
		gorgonR:  55974,
		deviceID: "7000000000000000001",
		medusa:   "BPFTZSy6HK9IhF4mPkT9SSOcnzMeKwABt8otQnd8gaYKWChmntZf8kq/EsY+r+S9BCzUk0Li+o4uvMl+0CnVhcbPTDW+9cvBGkiIID0VQ6+q9bqZTrB09bI2vqQdhtlEKbr16V17T0lCR74ynlp8SPpidoK7HYjTIRmNbF7uF/HJiP0guWXkcFVvBExD0WGWQty3dBSSfNfbbOzQ6jU53OGIJ+f5ZQsw6VcsV/QBo8rr4OpgJ41VFpKr8O9J31zRehff9j+D//w/gzhF",
		gorgon:   "8404a6da4001ed6d7ef9238a71721ae9cb31599479e79c6ef9f4",
	},
	{
		name:  "g3-branch1",
		query: "aid=8662&device_id=7000000000000000001&iid=7000000000000000002&version_name=6.5.1.32&ts=1700000008",
		body:  nil, ts: 1700000008, counter: 3,
		randoms:  [3]uint32{0x2396897c, 0x52c5b8ab, 0x01f4e7da},
		gorgonR:  5909,
		deviceID: "7000000000000000001",
		medusa:   "DfFTZSW6HK9BhF4mN0T9SSqcnzOruAABcsq698QBgFIK2F+NtY7mx3KBO7Zml7/9bAE+or3sS6swQsXtGdUOyTSsPCtGmbI8cNgiPN9vzdvLstc4wHICzjF1q8gprh8ayWOkMapF2AXknkuSdpRAN66zjnIEYXFyQU0cZek9Ya4jAv+CRXHn1osdsL8dIbsaigNj6NO6RsDVuyOwHVg+kEGboKjiV1j8bZAGpBw0gYClAFR9taf2izPJkIy+sBrrLfj/+dduf/vXbsVS",
		gorgon:   "8404151740012e1150a1345e5029360702057bd375258d75f7cf",
	},
}

// thlGorgon is THL's x-gorgon: the legacy Gorgon construction with SDK
// code 67764992, key flags {0x40,0x01} and header flag bytes {0x40,0x01}.
// It shares the production helpers (gorgonData/gorgonSchedule/gorgonKey/
// gorgonMix); only the three parameters differ from xGorgon.
func thlGorgon(query string, body []byte, ts uint32, random uint16) string {
	data := gorgonData(query, signingBodyHash(body), le32(67764992), ts)
	s := gorgonSchedule(gorgonKey(random, [2]byte{0x40, 0x01}))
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
	return hex.EncodeToString(join([]byte{0x84, 4, byte(random), byte(random >> 8), 0x40, 0x01}, data))
}

// TestTHLPortGorgon checks the ported THL gorgon against the oracle
// outputs, and proves the port differs from production xGorgon in ONLY
// the three documented parameters: re-running the port with the
// production parameters (code 67503104, flags {0,0}, header {0,0})
// reproduces production xGorgon byte-for-byte.
func TestTHLPortGorgon(t *testing.T) {
	for _, g := range thlOracleGroups {
		if got := thlGorgon(g.query, g.body, g.ts, g.gorgonR); got != g.gorgon {
			t.Errorf("%s: thlGorgon=%s, want THL %s", g.name, got, g.gorgon)
		}
		// Same construction, production parameters -> production output.
		data := gorgonData(g.query, signingBodyHash(g.body), le32(67503104), g.ts)
		s := gorgonSchedule(gorgonKey(g.gorgonR, [2]byte{0, 0}))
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
		prod := hex.EncodeToString(join([]byte{0x84, 4, byte(g.gorgonR), byte(g.gorgonR >> 8), 0, 0}, data))
		if want := xGorgon(g.query, g.body, g.ts, g.gorgonR); prod != want {
			t.Errorf("%s: port-with-production-params=%s, want xGorgon %s", g.name, prod, want)
		}
		if prod == g.gorgon {
			t.Errorf("%s: production xGorgon unexpectedly equals THL gorgon", g.name)
		}
	}
}

// thlRawChecksum is THL's rawChecksum: e=seed; per byte, even bytes mix
// with (e>>>3^e) and odd bytes with (e>>>5^e) after the byte fold.
// With count=12 it is identical to our signingChecksum (same seed
// 0x20220420, same per-byte math); THL's field-13 check uses count=8
// with bits 4 and 32 cleared instead.
func thlRawChecksum(data []byte, seed uint32, count int) uint32 {
	e := seed
	for i := 0; i < count; i++ {
		var n uint32
		if i&1 == 1 {
			n = e>>5 ^ e
		} else {
			n = e>>3 ^ e
		}
		var v uint32
		if i&1 == 1 {
			v = ^(uint32(data[i]) | e<<11)
		} else {
			v = uint32(data[i]) ^ e<<7
		}
		e = (v ^ n)
	}
	return e
}

func TestTHLPortRawChecksum(t *testing.T) {
	// 12-byte form must equal signingChecksum (same math, same seed;
	// signingChecksum returns (raw|4)^0x1000000).
	head := []byte{0x94, 0x53, 0xf3, 0x2d, 0x76, 0xec, 0x1d, 0xc1, 0xdf, 0x9e, 0x87, 0x2f, 0x5d, 0x57, 0xf1, 0x95}
	if got, want := (thlRawChecksum(head, 0x20220420, 12)|4)^0x1000000, signingChecksum(head); got != want {
		t.Errorf("12-byte check=%08x, want signingChecksum %08x", got, want)
	}
	// The §1.1 branch-0 vector check word pins the 12-byte form
	// (digest tail bytes 7e 14 19 39 = LE uint32 0x3919147e).
	if got := (thlRawChecksum(head, 0x20220420, 12) | 4) ^ 0x1000000; got != 0x3919147e {
		t.Errorf("12-byte check=%08x, want 3919147e", got)
	}
	// THL's field-13 form (8 bytes, bits 4/32 cleared) differs.
	if got := (thlRawChecksum(head, 0x20220420, 8) &^ 0x24) ^ 0x1000000; got != 0x37c12d59 {
		t.Errorf("8-byte THL check=%08x, want 37c12d59", got)
	}
}

// thlF13Check is the check word THL appends to a field-13 head:
// rawChecksum over the first 8 head bytes, bits 4 and 32 cleared,
// XOR 0x1000000. (The production signingChecksum uses 12 bytes and
// sets bit 4; the two agree only when the head's bytes 8..11 do not
// affect the state — they do in general, so the words differ.)
func thlF13Check(head []byte) uint32 {
	return (thlRawChecksum(head, 0x20220420, 8) &^ 0x24) ^ 0x1000000
}

// thlF13SHASeeds / thlF13SHARows are THL PublicSha's per-index seed and
// round-row tables (a = floor(selector/3)). The expansion, table,
// initial state and pad are the same as our hashF13Profile; only the
// seed/row tables differ from ours (index 4's seed happens to equal our
// f13V5Seed, 0x9d4a97c2).
var thlF13SHASeeds = [6]uint32{0xee47628f, 0xfea29f0d, 0xd48bffbe, 0xc463604f, 0x9d4a97c2, 0xe73bef7f}

var thlF13SHARows = [6][11]int{
	{100, 4, 0, 2, 5, 6, 1, 3, 0, 7, 7},
	{96, 0, 5, 7, 2, 1, 3, 6, 5, 4, 2},
	{94, 3, 7, 0, 1, 2, 5, 6, 5, 4, 3},
	{97, 2, 6, 1, 5, 3, 4, 7, 1, 0, 4},
	{96, 1, 3, 4, 0, 6, 2, 5, 0, 7, 7},
	{99, 1, 6, 0, 3, 5, 2, 7, 5, 4, 6},
}

// thlF13SHA is THL's PublicSha head (selector%3==0): the SHA-256-style
// expansion of our hashF13Profile with THL's seed/row tables. Returns
// the 16-byte head; the caller appends the THL check word.
func thlF13SHA(qh, bh []byte, ts uint32, nibble uint32) []byte {
	index := (nibble * 171) >> 9
	seed := thlF13SHASeeds[index]
	row := thlF13SHARows[index]
	count2 := seed + ts

	var tt [64]uint32
	for i, w := range f13Table {
		tt[i] = bits.RotateLeft32(w, -int((count2+1)&31))
	}
	pad := make([]byte, 4)
	for i, v := range []uint32{0xfa, 0x45, 0x61, 0xd7} {
		pad[i] = byte((v | v<<8) >> ((count2 + 2) & 7))
	}
	data := join(qh, bh, le32(ts), pad, unhex("00000000000001a0"))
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
	var out []byte
	for i := range d {
		out = append(out, be32(d[i]+initial[i])...)
	}
	for i := 0; i < 16; i++ {
		out[i] ^= out[i+16]
	}
	return out[:16]
}

// thlMD5K is THL's custom MD5 K table (PublicMd5Mi's Oi): a fully
// custom 64-entry table — zero values overlap the standard MD5 K
// table. The structure (F functions, shifts, state rotation) is
// standard MD5; only the K table and the initial/final constants are
// custom.
var thlMD5K = [64]uint32{
	0xa7aefe20, 0x7149f1d6, 0x47e4ca07, 0xe9b58f67, 0x93b924de, 0xc614d0f5, 0x38afe0ef, 0xb2bbad73, 0xe24444c3, 0x9d3aec9b, 0xdf7b37e4, 0xd8b16d40, 0xf8ac31b8, 0x76b9a90b, 0x31d833ee, 0x953fce64, 0x353595a4, 0x4609c13b, 0x36925008, 0x8c6d0925, 0x5df5c177, 0x1cfbf52b, 0x8a4fa7f0, 0x114ca35e, 0x8193f984, 0x7a7a8733, 0x316ab4d5, 0x3c20cfc9, 0xa6d84453, 0x3a18500c, 0x798ec47a, 0x97a76b28, 0x66c4ff96, 0x51716443, 0xdd2fc3b, 0xb5696da7, 0xbbeb3ac5, 0x5c53d204, 0xd32608ce, 0x7279b9ec, 0xf4188ecf, 0xf7d793db, 0x332cc491, 0xab76ae15, 0x9bebe727, 0x18a01384, 0x5be9f8a7, 0x5f90a754, 0x39b663c0, 0x36673c83, 0x7c92f514, 0x9d7d94d7, 0xe2e8d9aa, 0x5f7e9ea9, 0x7abd4551, 0x569e05da, 0x40a25632, 0x3df5a9a5, 0xbab37d80, 0x454286dc, 0x3f5d4e78, 0x3d7b75d, 0xb1fe4af7, 0xa5ab26a3,
}

// thlMD5Schedules are the five 64-entry message-word orders
// (PublicMd5Zi's schedule table), selected by a = ((selector&13)*86
// high bytes). Round r of a schedule uses entries [r*16, r*16+16).
var thlMD5Schedules = [5][64]int{
	{8, 1, 12, 11, 9, 6, 0, 4, 13, 7, 3, 2, 10, 5, 14, 15, 8, 3, 6, 14, 11, 9, 15, 5, 0, 1, 10, 13, 7, 4, 2, 12, 13, 3, 11, 1, 14, 11, 4, 12, 6, 8, 5, 7, 2, 9, 15, 10, 13, 7, 15, 3, 12, 0, 6, 5, 5, 1, 4, 11, 2, 14, 9, 10},
	{9, 8, 13, 6, 10, 7, 14, 11, 0, 1, 2, 15, 12, 4, 5, 3, 9, 2, 7, 5, 6, 10, 3, 4, 14, 8, 12, 0, 1, 11, 15, 13, 0, 2, 6, 8, 5, 6, 11, 13, 7, 9, 4, 1, 15, 10, 3, 12, 0, 1, 3, 2, 13, 14, 7, 4, 4, 8, 11, 6, 15, 5, 10, 12},
	{10, 11, 7, 14, 9, 12, 2, 13, 3, 6, 15, 5, 0, 8, 1, 4, 10, 15, 12, 1, 14, 9, 4, 8, 2, 11, 0, 3, 6, 13, 5, 7, 3, 15, 14, 11, 1, 14, 13, 7, 12, 10, 8, 6, 5, 9, 4, 0, 3, 6, 4, 15, 7, 2, 12, 8, 8, 11, 13, 14, 5, 1, 9, 0},
	{7, 5, 11, 12, 6, 1, 15, 14, 13, 8, 4, 3, 9, 0, 10, 2, 7, 4, 1, 10, 12, 6, 2, 0, 15, 5, 9, 13, 8, 14, 3, 11, 13, 4, 12, 5, 10, 12, 14, 11, 1, 7, 0, 8, 3, 6, 2, 9, 13, 8, 2, 4, 11, 15, 1, 0, 0, 5, 14, 12, 3, 10, 6, 9},
	{5, 8, 3, 6, 4, 2, 0, 12, 10, 7, 15, 9, 13, 11, 1, 14, 5, 15, 2, 1, 6, 4, 14, 11, 0, 8, 13, 10, 7, 12, 9, 3, 10, 15, 6, 8, 1, 6, 12, 3, 2, 5, 11, 7, 9, 4, 14, 13, 10, 7, 14, 15, 3, 0, 2, 11, 11, 8, 12, 6, 9, 1, 4, 13},
}

// thlMD5Seeds are PublicMd5Zi's five seed constants, selected by the
// same index a as the schedule.
var thlMD5Seeds = [5]uint32{2560851803, 3874480130, 3239760911, 3714875250, 2728712785}

// thlMD5Step is one MD5 round step (THL's ut): new_a = b +
// rotl(a + F(b,c,d) + msg + K, shift).
func thlMD5Step(round int, a, b, c, d, msg uint32, shift int, k uint32) uint32 {
	var f uint32
	switch round {
	case 0:
		f = (b & c) | (^b & d)
	case 1:
		f = (b & d) | (c & ^d)
	case 2:
		f = b ^ c ^ d
	default:
		f = c ^ (b | ^d)
	}
	return b + bits.RotateLeft32(a+f+msg+k, shift)
}

// thlMD5Compress is THL's PublicMd5Mi: a standard-MD5-structure
// compression over one 64-byte block, with the custom K table and
// custom initial/final constants. Returns the 16-byte head; the
// caller appends the THL check word (the Nt check inside the JS
// return is discarded by components, which recomputes it).
func thlMD5Compress(x []byte, u uint32, schedule [64]int, shift uint32) []byte {
	var k [64]uint32
	for i, v := range thlMD5K {
		k[i] = bits.RotateLeft32(v, -int(shift&31))
	}
	o := [4]uint32{
		bits.RotateLeft32(2044785403, -int(u&31)),
		bits.RotateLeft32(3367314800, -int(u&31)),
		bits.RotateLeft32(3955423437, -int(u&31)),
		bits.RotateLeft32(2081443219, -int(u&31)),
	}
	a2 := (u + 6) & 255
	c2 := [4]uint32{
		bits.RotateLeft32(431900774, -int(a2&31)),
		bits.RotateLeft32(3898181300, -int(a2&31)),
		bits.RotateLeft32(3785044590, -int(a2&31)),
		bits.RotateLeft32(1909577684, -int(a2&31)),
	}
	var s [16]uint32
	for i := 0; i < 16; i++ {
		s[i] = binary.LittleEndian.Uint32(x[i*4:])
	}
	u2, f, h, d := o[0], o[1], o[2], o[3]
	shifts := [4][16]int{
		{7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22},
		{5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20},
		{4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23},
		{6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21},
	}
	for round := 0; round < 4; round++ {
		for g := 0; g < 16; g++ {
			v := g & 3
			var a, b, cc, dd uint32
			switch v {
			case 0:
				a, b, cc, dd = u2, f, h, d
			case 1:
				a, b, cc, dd = d, u2, f, h
			case 2:
				a, b, cc, dd = h, d, u2, f
			default:
				a, b, cc, dd = f, h, d, u2
			}
			res := thlMD5Step(round, a, b, cc, dd, s[schedule[round*16+g]], shifts[round][g], k[round*16+g])
			switch v {
			case 0:
				u2 = res
			case 1:
				d = res
			case 2:
				h = res
			default:
				f = res
			}
		}
	}
	y := make([]byte, 16)
	binary.LittleEndian.PutUint32(y[0:], (o[0]+u2)^c2[0])
	binary.LittleEndian.PutUint32(y[4:], (o[1]+f)^c2[1])
	binary.LittleEndian.PutUint32(y[8:], (o[2]+h)^c2[2])
	binary.LittleEndian.PutUint32(y[12:], (o[3]+d)^c2[3])
	return y
}

// thlF13MD5 is THL's PublicMd5Zi head (selector%3==2): the 64-byte
// message is queryHash || bodyHash || le32(epoch) || pad(8) ||
// a0010000, compressed by thlMD5Compress. Returns the 16-byte head.
func thlF13MD5(qh, bh []byte, ts uint32, nibble uint32) []byte {
	o := (nibble & 13) * 86
	a := ((o >> 15) & 255) + ((o >> 8) & 255)
	c := thlMD5Seeds[a]
	shift := (c + ts + 1) & 255
	u := c + ts
	f := (u + 5) & 7
	pad := make([]byte, 8)
	for j, v := range []uint32{132, 150, 119, 157, 212, 21, 11, 248} {
		pad[j] = byte((v | v<<8) >> f)
	}
	x := join(qh, bh, le32(ts), pad, unhex("a0010000"))
	return thlMD5Compress(x, u, thlMD5Schedules[a], shift)
}

// thlWord is a 64-bit word as [hi, lo] uint32s, matching THL's
// [high, low] pair representation.
type thlWord struct{ hi, lo uint32 }

func thlWordXor(a, b thlWord) thlWord { return thlWord{a.hi ^ b.hi, a.lo ^ b.lo} }

// thlWordRor is a 64-bit rotate-right (THL's ror).
func thlWordRor(v thlWord, n uint) thlWord {
	n &= 63
	if n == 0 {
		return v
	}
	if n >= 32 {
		v = thlWord{v.lo, v.hi}
		n -= 32
	}
	if n == 0 {
		return v
	}
	return thlWord{(v.hi >> n) | (v.lo << (32 - n)), (v.lo >> n) | (v.hi << (32 - n))}
}

// thlWordByte extracts the byte at bit position shift (THL's wordByte):
// shifts 56..32 read the high word MSB-first, shifts 24..0 the low word.
func thlWordByte(v thlWord, shift uint) byte {
	if shift < 32 {
		return byte(v.lo >> (shift & 31))
	}
	return byte(v.hi >> (shift & 31))
}

func thlWordBE64(b []byte) thlWord {
	return thlWord{binary.BigEndian.Uint32(b[0:]), binary.BigEndian.Uint32(b[4:])}
}

// thlThirdProfile is thirdHead's per-selector parameter set.
type thlThirdProfile struct {
	scalar    uint32
	inPerm    [8]int
	lenXorIdx int
}

// thlThirdTransform is thirdHead's transform: output word i is the XOR
// of one entry from each of the 8 tables, indexed by byte j (MSB-first)
// of input word v[(i-j)&7].
func thlThirdTransform(tables [8][256]thlWord, v [8]thlWord) [8]thlWord {
	var out [8]thlWord
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			out[i] = thlWordXor(out[i], tables[j][thlWordByte(v[(i-j+8)%8], uint(56-8*j))])
		}
	}
	return out
}

// thlF13Third is THL's thirdHead head (selector%3==1): a custom 64-bit
// hash over queryHash || bodyHash || le32(epoch), padded to 128 bytes
// (0x80, zeros, 0x01a0 bit-length trailer), two 64-byte blocks through
// a 10-round table transform. Only selector 13 is ported: it is the
// only branch-1 selector the oracle covers, and the other four
// selectors' tables (80KB, all distinct) would be unverifiable.
// Returns the 16-byte head.
func thlF13Third(qh, bh []byte, ts uint32, nibble uint32) []byte {
	if nibble != 13 {
		panic("thlF13Third: only selector 13 is ported (no oracle coverage for other branch-1 selectors)")
	}
	profile := thlThirdProfiles[nibble]
	c := profile.scalar
	h0 := thlWordRor(thlWord{0, ts}, uint((ts+c-1)&63))
	var h [8]thlWord
	for i := range h {
		h[i] = h0
	}
	var rc [11]thlWord
	for i, v := range thlLiteralRows {
		rc[i] = thlWordRor(v, uint((ts+c)&63))
	}
	data := join(qh, bh, le32(ts))
	padded := make([]byte, 128)
	copy(padded, data)
	padded[len(data)] = 128
	padded[126] = 1
	padded[127] = 160
	for index := 0; index < 2; index++ {
		var block [8]thlWord
		for i := 0; i < 8; i++ {
			block[i] = thlWordBE64(padded[index*64+i*8:])
		}
		var key [8]thlWord
		if index == 1 {
			for i, p := range [8]int{4, 5, 6, 7, 0, 1, 2, 3} {
				key[i] = h[p]
			}
		} else {
			key = h
		}
		var state [8]thlWord
		if index == 1 {
			state = key
			state[profile.lenXorIdx] = thlWordXor(state[profile.lenXorIdx], thlWord{0, 416})
		} else {
			for i := range state {
				state[i] = thlWordXor(key[i], block[profile.inPerm[i]])
			}
		}
		for i := 1; i <= 10; i++ {
			key = thlThirdTransform(thlThirdTable13, key)
			key[0] = thlWordXor(key[0], rc[i])
			state = thlThirdTransform(thlThirdTable13, state)
			for j := range state {
				state[j] = thlWordXor(state[j], key[j])
			}
		}
		for i := range h {
			h[i] = thlWordXor(thlWordXor(h[i], state[i]), block[(i+1)&7])
		}
	}
	var packed [32]byte
	for k := 0; k < 8; k++ {
		v := h[7-k]
		packed[k*4+0] = thlWordByte(v, 8)
		packed[k*4+1] = thlWordByte(v, 24)
		packed[k*4+2] = thlWordByte(v, 40)
		packed[k*4+3] = thlWordByte(v, 48)
	}
	out := make([]byte, 16)
	for i := 0; i < 16; i++ {
		out[i] = packed[i] ^ packed[i+16]
	}
	return out
}

// thlF13 is THL's field-13 digest (components): 16-byte head by
// selector%3 (0=SHA, 2=MD5, 1=thirdHead) plus the THL check word.
func thlF13(qh, bh []byte, ts uint32) []byte {
	nibble := f13RawNibble(qh, bh, ts)
	var head []byte
	switch nibble % 3 {
	case 0:
		head = thlF13SHA(qh, bh, ts, nibble)
	case 2:
		head = thlF13MD5(qh, bh, ts, nibble)
	default:
		head = thlF13Third(qh, bh, ts, nibble)
	}
	return join(head, le32(thlF13Check(head)))
}

// thlCarrierPlanes is THL's extract/embed bit-plane table: for the byte
// built from word w of plane p, output bit d comes from source bit s of
// that word (byte s/8, bit s%8). Plane 0 is exactly the production V5
// carrier's wire/compact mapping (verified numerically); planes 1..7
// are only reached when the packed message is shorter than 248 bytes
// (fewer than 31 words), which is why the production carrier — whose
// messages are always long — never needs them. The production
// aesV3.encrypt panics on such short input (it indexes source[0:248]);
// the port must handle it because THL's message is only 160 bytes.
var thlCarrierPlanes = [8][8]int{
	{47, 6, 34, 19, 49, 56, 28, 13},
	{40, 7, 35, 20, 50, 57, 29, 14},
	{41, 0, 36, 21, 51, 58, 30, 15},
	{42, 1, 37, 22, 52, 59, 31, 8},
	{43, 2, 38, 23, 53, 60, 24, 9},
	{44, 3, 39, 16, 54, 61, 25, 10},
	{45, 4, 32, 17, 55, 62, 26, 11},
	{46, 5, 33, 18, 48, 63, 27, 12},
}

// thlExtract repacks the first 31 bytes out of a packed message through
// the bit planes, in plane order (plane 0's words first, then plane 1's,
// and so on). For a message of 248 bytes or more this is exactly the
// production carrier's extract (plane 0 only).
func thlExtract(data []byte) []byte {
	var out []byte
	words := len(data) / 8
	for _, plane := range thlCarrierPlanes {
		for w := 0; w < words; w++ {
			var v byte
			for d, s := range plane {
				v |= ((data[w*8+s/8] >> (s % 8)) & 1) << d
			}
			out = append(out, v)
			if len(out) == 31 {
				return out
			}
		}
	}
	return out
}

// thlCipher is the carrier CBC over the 31 extracted bytes plus a
// 1-byte PKCS#7-style pad (value 1): two 16-byte blocks chained off
// the IV. It reuses the production block cipher; only the bit-plane
// repack around it is THL's.
func thlCipher(carrier *aesV3, extracted, iv []byte) []byte {
	var plain [32]byte
	copy(plain[:], extracted)
	plain[31] = 1
	var key []byte
	previous := iv
	for i := 0; i < 32; i += 16 {
		block := append([]byte(nil), plain[i:i+16]...)
		for j := range block {
			block[j] ^= previous[j]
		}
		previous = carrier.block(block)
		key = append(key, previous...)
	}
	return key
}

// thlEmbed writes the first 31 keystream bytes back into the packed
// message through the same bit planes, in the same order.
func thlEmbed(data, coded []byte) []byte {
	out := append([]byte(nil), data...)
	index := 0
	words := len(data) / 8
	for _, plane := range thlCarrierPlanes {
		for w := 0; w < words; w++ {
			for d, s := range plane {
				at := w*8 + s/8
				out[at] = out[at] & ^(byte(1)<<(s%8)) | ((coded[index]>>d)&1)<<(s%8)
			}
			index++
			if index == 31 {
				return out
			}
		}
	}
	return out
}

// thlMedusa seals one oracle group's medusa with THL's parameters:
// head byte 0xca (= rawChecksum(material)&255), prefix word 5, V5
// magic/signKey/carrier, randoms[1] as seal random, randoms[2] as
// packed random. The seal shape is the same as the production
// medusaSeal; only the bit-plane repack differs (multi-plane, because
// THL's message is short), so it is spelled out here instead of
// calling medusaSeal.
func thlMedusa(g thlOracleGroup) string {
	bh := signingBodyHash(g.body)
	qh := sm3([]byte(g.query))
	f13 := thlF13(qh, bh[:], g.ts)
	message := thlMedusaMessage(qh, f13, g.ts, g.deviceID, g.counter, g.randoms[0])
	hash, seed := medusaHashSeed(mobileSignKey, g.randoms[1])
	transformed := medusaTransform(medusaFlags(), message, hash, seed)
	check := medusaCheck(qh[0], f13[0])
	packed := join([]byte{v5MedusaHead}, le32(g.randoms[2]), le32(check), transformed, []byte{byte(g.randoms[1] >> 16), byte(g.randoms[1] >> 24)})
	key, iv := md5.Sum(mobileSignKey[:16]), md5.Sum(mobileSignKey[16:])
	carrier := newSigningCarrier(key[:], g.ts, true)
	coded := thlCipher(carrier, thlExtract(packed), iv[:])
	embedded := thlEmbed(packed, coded)
	prefix := medusaPrefix(v5MedusaPrefixWord, mobileMagic, g.ts)
	return base64.StdEncoding.EncodeToString(join(prefix, []byte{byte(g.randoms[1]), byte(g.randoms[1] >> 8), 0, 1}, coded[31:], embedded))
}

// TestTHLPortMedusa checks the ported THL medusa against the oracle
// outputs byte-for-byte, and checks the shared envelope prefix against
// the production builder.
func TestTHLPortMedusa(t *testing.T) {
	for _, g := range thlOracleGroups {
		if got := thlMedusa(g); got != g.medusa {
			t.Errorf("%s: thlMedusa mismatch\n got %s\nwant %s", g.name, got, g.medusa)
			continue
		}
		// Prefix must equal the production V5 prefix (same word/magic/ts).
		raw, _ := base64.StdEncoding.DecodeString(g.medusa)
		prof := activeProfile()
		wantPrefix := medusaPrefix(v5MedusaPrefixWord, prof.magic, g.ts)
		if got := raw[:20]; hex.EncodeToString(got) != hex.EncodeToString(wantPrefix) {
			t.Errorf("%s: prefix %x, want production prefix %x", g.name, got, wantPrefix)
		}
	}
}

// thlProtoField is one decoded protobuf field (varint or
// length-delimited) from a medusa message.
type thlProtoField struct {
	num    int
	varint uint64
	bytes  []byte
}

// thlParseProto decodes a protobuf message (tag varint + zigzag-varint
// or length-delimited values, as produced by proto/sf) into fields.
func thlParseProto(b []byte) []thlProtoField {
	var out []thlProtoField
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return out
		}
		b = b[n:]
		num, wire := int(tag>>3), int(tag&7)
		switch wire {
		case 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return out
			}
			b = b[m:]
			out = append(out, thlProtoField{num: num, varint: v})
		case 2:
			l, m := binary.Uvarint(b)
			if m <= 0 || uint64(len(b)-m) < l {
				return out
			}
			b = b[m:]
			out = append(out, thlProtoField{num: num, bytes: b[:l]})
			b = b[l:]
		default:
			return out
		}
	}
	return out
}

func thlFieldMap(b []byte) map[int]thlProtoField {
	m := make(map[int]thlProtoField)
	for _, f := range thlParseProto(b) {
		m[f.num] = f
	}
	return m
}

// thlZigzag decodes a zigzag varint back to a signed value.
func thlZigzag(v uint64) int64 { return int64(v>>1) ^ -int64(v&1) }

// TestTHLPortVsProductionGorgon is the three-way gorgon comparison:
// THL oracle output, the Go port, and the production builders. The
// port reuses the production legacy machinery (gorgonSchedule,
// gorgonKey, keystream loop, gorgonMix) with THL's code and flags, so
// port == oracle proves the machinery is shared and the ONLY
// divergences from production legacy xGorgon are the SDK code
// (67503104 vs 67764992) and the key flags ({0,0} vs {0x40,0x01}).
// The full-mobile production path additionally differs in the RC4
// variant (stdlib real RC4 vs the assignment-not-swap KSA); that is
// isolated on g2 (non-nil body, so the body hash is identical) by
// running the full-mobile machinery with THL's code and flags and
// showing it still differs from THL.
func TestTHLPortVsProductionGorgon(t *testing.T) {
	for _, g := range thlOracleGroups {
		if got := thlGorgon(g.query, g.body, g.ts, g.gorgonR); got != g.gorgon {
			t.Errorf("%s: port != oracle gorgon", g.name)
		}
		prod := xGorgon(g.query, g.body, g.ts, g.gorgonR)
		if prod == g.gorgon {
			t.Errorf("%s: production legacy xGorgon unexpectedly equals THL gorgon", g.name)
		}
		// Header shape is shared except for the flag bytes (4-5):
		// THL carries its key flags {0x40,0x01} there, production
		// carries {0,0} — that IS one of the documented divergences.
		raw, _ := hex.DecodeString(g.gorgon)
		praw, _ := hex.DecodeString(prod)
		if hex.EncodeToString(raw[:4]) != hex.EncodeToString(praw[:4]) {
			t.Errorf("%s: gorgon header (first 4 bytes) differs: thl %x prod %x", g.name, raw[:4], praw[:4])
		}
		if got := hex.EncodeToString(raw[4:6]); got != "4001" {
			t.Errorf("%s: THL gorgon flag bytes = %s, want 4001", g.name, got)
		}
		if got := hex.EncodeToString(praw[4:6]); got != "0000" {
			t.Errorf("%s: production gorgon flag bytes = %s, want 0000", g.name, got)
		}
		// The full-mobile path (real RC4) diverges even with THL's
		// code and flags: isolate the RC4 variant on g2, where the
		// body hash is the same for both paths.
		if g.name == "g2-branch2" {
			data := gorgonData(g.query, signingBodyHash(g.body), le32(67764992), g.ts)
			key := gorgonKey(g.gorgonR, [2]byte{0x40, 0x01})
			stream, _ := rc4.NewCipher(key[:])
			stream.XORKeyStream(data, data)
			gorgonMix(data)
			fm := hex.EncodeToString(join([]byte{0x84, 4, byte(g.gorgonR), byte(g.gorgonR >> 8), 0, 0}, data))
			if fm == g.gorgon {
				t.Errorf("g2: full-mobile machinery with THL code/flags unexpectedly equals THL gorgon — RC4 variant is not a divergence")
			}
		}
	}
}

// TestTHLPortVsProductionMedusa is the three-way medusa comparison:
// THL oracle output, the Go port, and the production V5 builder fed
// the same randoms. The 20-byte prefix and the 4-byte marker must be
// identical across all three (same word/magic/ts, same seal random);
// the embedded data differs because the messages differ, and the
// message comparison below pins exactly how.
func TestTHLPortVsProductionMedusa(t *testing.T) {
	isolatePlaybackSession(t)
	dev := &device{DeviceID: "7000000000000000001", IID: "7000000000000000002"}
	for _, g := range thlOracleGroups {
		// Production consumes 5 randoms: envLaunch, envPID, field 3,
		// seal random, packed random. Feed the oracle's three in the
		// last three slots so field 3 / seal / packed match THL's.
		draws := []uint32{0x11111111, 0x22222222, g.randoms[0], g.randoms[1], g.randoms[2]}
		at := 0
		next := func() uint32 { v := draws[at]; at++; return v }
		prod := buildMobileMedusa(g.query, g.body, g.ts, dev, "A123456789012345678901234", 1700000000000, next)
		if at != len(draws) {
			t.Fatalf("%s: production consumed %d randoms, want %d", g.name, at, len(draws))
		}
		if got := thlMedusa(g); got != g.medusa {
			t.Errorf("%s: port != oracle medusa", g.name)
		}
		// Prefix and marker must match across all three.
		raw, _ := base64.StdEncoding.DecodeString(g.medusa)
		praw, _ := base64.StdEncoding.DecodeString(prod)
		if hex.EncodeToString(raw[:20]) != hex.EncodeToString(praw[:20]) {
			t.Errorf("%s: medusa prefix differs: thl %x prod %x", g.name, raw[:20], praw[:20])
		}
		if hex.EncodeToString(raw[20:24]) != hex.EncodeToString(praw[20:24]) {
			t.Errorf("%s: medusa marker differs: thl %x prod %x", g.name, raw[20:24], praw[20:24])
		}
		// The embedded data must differ (different messages).
		if hex.EncodeToString(raw[25:]) == hex.EncodeToString(praw[25:]) {
			t.Errorf("%s: embedded medusa data unexpectedly identical to production", g.name)
		}

		// Message-level comparison: build both messages directly.
		bh := signingBodyHash(g.body)
		qh := sm3([]byte(g.query))
		f13prod := hashF13Profile(qh, bh[:], g.ts, true)
		f13thl := thlF13(qh, bh[:], g.ts)
		prof := activeProfile()
		mdraws := []uint32{0x11111111, 0x22222222, g.randoms[0]}
		mat := 0
		mnext := func() uint32 { v := mdraws[mat]; mat++; return v }
		prodMsg := mobileMedusaMessage(prof.raw.Playback, prof.raw.Playback.MedusaV5, prof.magic, g.query, bh, qh, f13prod, g.ts, dev, "A123456789012345678901234", 1700000000000, mnext)
		thlMsg := thlMedusaMessage(qh, f13thl, g.ts, g.deviceID, g.counter, g.randoms[0])
		pf, tf := thlFieldMap(prodMsg), thlFieldMap(thlMsg)

		// Shared fields must be identical: magic, 5, field-3 random,
		// "8662", device id, license, SDK version, SDK code, flags,
		// ts, query-hash prefix, ts again.
		for _, num := range []int{1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 17} {
			p, okP := pf[num]
			th, okT := tf[num]
			if !okP || !okT {
				t.Errorf("%s: field %d missing (prod %v, thl %v)", g.name, num, okP, okT)
				continue
			}
			if p.varint != th.varint || hex.EncodeToString(p.bytes) != hex.EncodeToString(th.bytes) {
				t.Errorf("%s: shared field %d differs: prod varint=%d bytes=%x, thl varint=%d bytes=%x", g.name, num, p.varint, p.bytes, th.varint, th.bytes)
			}
		}
		// Field 13 must now be identical: since the full 16-selector
		// merge (2026-12-11) production computes the same SDK head and
		// SDK tail as THL for every selector except 12, whose
		// production tail deliberately remains the long-standing
		// signingChecksum word (heads still match). None of the three
		// oracle groups selects 12, so all three compare fully equal —
		// an independent cross-check of the merged implementation.
		if nibble := f13RawNibble(qh, bh[:], g.ts); nibble == 12 {
			if hex.EncodeToString(pf[13].bytes[:16]) != hex.EncodeToString(tf[13].bytes[:16]) {
				t.Errorf("%s: field 13 head differs from THL", g.name)
			}
			if hex.EncodeToString(pf[13].bytes[16:]) == hex.EncodeToString(tf[13].bytes[16:]) {
				t.Errorf("%s: selector-12 tail unexpectedly equals SDK/THL tail", g.name)
			}
		} else if hex.EncodeToString(pf[13].bytes) != hex.EncodeToString(tf[13].bytes) {
			t.Errorf("%s: field 13 differs from THL: prod %x thl %x", g.name, pf[13].bytes, tf[13].bytes)
		}
		if got := pf[13].bytes; hex.EncodeToString(got) != hex.EncodeToString(f13prod) {
			t.Errorf("%s: production field 13 != hashF13Profile output", g.name)
		}
		if got := tf[13].bytes; hex.EncodeToString(got) != hex.EncodeToString(f13thl) {
			t.Errorf("%s: THL field 13 != thlF13 output", g.name)
		}
		// Field 15 counters must differ: production
		// (305,4,694367,1621072674) vs THL (counter,694367,694367,694367).
		pc, tc := thlFieldMap(pf[15].bytes), thlFieldMap(tf[15].bytes)
		wantP := map[int]int64{1: 305, 2: 4, 3: 694367, 5: 1621072674}
		wantT := map[int]int64{1: int64(g.counter), 2: 694367, 3: 694367, 5: 694367}
		for num, want := range wantP {
			if got := thlZigzag(pc[num].varint); got != want {
				t.Errorf("%s: production field 15.%d = %d, want %d", g.name, num, got, want)
			}
		}
		for num, want := range wantT {
			if got := thlZigzag(tc[num].varint); got != want {
				t.Errorf("%s: THL field 15.%d = %d, want %d", g.name, num, got, want)
			}
		}
		// Production-only fields must be present in production and
		// absent in THL: version name (7), device token (16),
		// "none" (20), field-21 state (21), env (23), state JSON (24).
		for _, num := range []int{7, 16, 20, 21, 23, 24} {
			if _, ok := pf[num]; !ok {
				t.Errorf("%s: production field %d missing", g.name, num)
			}
			if _, ok := tf[num]; ok {
				t.Errorf("%s: THL field %d unexpectedly present", g.name, num)
			}
		}
	}
}

// thlMedusaMessage builds THL's medusa protobuf message: fields
// 1,2,3,4,5,6,8,9,10,12,13,14,15,17 only — no env (23), no state (24),
// no versionName (7), no device token (16), no queryHash field (19),
// no "none" (20), no field-21. Field 15 counters are
// (counter,694367,694367,694367).
func thlMedusaMessage(qh, f13 []byte, ts uint32, deviceID string, counter int, field3Random uint32) []byte {
	flags := make([]byte, 8)
	return proto(sf(1, mobileMagic), sf(2, 5), sf(3, int(field3Random)),
		sf(4, "8662"), sf(5, deviceID), sf(6, "646637794"), sf(8, "v04.10.03-ml-android"),
		sf(9, 67764992), sf(10, flags), sf(12, ts), sf(13, f13), sf(14, qh[:6]),
		sf(15, proto(sf(1, counter), sf(2, 694367), sf(3, 694367), sf(5, 694367))),
		sf(17, ts))
}

// thlLiteralRows are thirdHead's 11 round-constant words.
var thlLiteralRows = [11]thlWord{
	{0x87aeea5d, 0xab37cd6b}, // 0x87aeea5dab37cd6b
	{0x7ff48bec, 0xb4f54087}, // 0x7ff48becb4f54087
	{0xb0724c06, 0x706bbd5d}, // 0xb0724c06706bbd5d
	{0x1fe5dfb1, 0x143e328d}, // 0x1fe5dfb1143e328d
	{0x1a2331d0, 0xaf4f1f2},  // 0x1a2331d00af4f1f2
	{0xcaff7131, 0xbb1e71ba}, // 0xcaff7131bb1e71ba
	{0x33385e10, 0x42752218}, // 0x33385e1042752218
	{0xff01ed65, 0xd4a441fb}, // 0xff01ed65d4a441fb
	{0xadb1ec8, 0x828c80e8},  // 0xadb1ec8828c80e8
	{0x62475d12, 0xf4e06fe7}, // 0x62475d12f4e06fe7
	{0xbd0b23, 0x8da4fe72},   // 0xbd0b238da4fe72
}

// thlThirdTable13 is thirdHead's 8x256 64-bit table for selector 13
// (the only branch-1 selector the oracle covers). Each row hex
// decodes to 2048 bytes; entry i is the little-endian 64-bit word
// at byte offset i*8.
var thlThirdTable13 = [8][256]thlWord{
	{
		{0x260bd97b, 0xb801fb75}, {0x8eeb74a4, 0x3b8bdd9f}, {0xa48e3b74, 0xddeb9f8b}, {0x74a4dd3b, 0x9f8e8beb},
		{0xda69e9d5, 0xe79a4097}, {0xd5dae7e9, 0x4069979a}, {0xe9d540e7, 0x97da9a69}, {0xe7e99740, 0x9ad569da},
		{0x1114455a, 0x34e14a67}, {0x5a113445, 0x4a1467e1}, {0xdf339fee, 0x80f8a17d}, {0xeedf809f, 0xa1337df8},
		{0x8b01cd9, 0xf159c473}, {0xd908f11c, 0xc4b07359}, {0x1cd9c4f1, 0x730859b0}, {0xf11c73c4, 0x59d9b008},
		{0x5d9bda15, 0x5738b38b}, {0x680746ee, 0xf6d19f5f}, {0xee68f646, 0x9f075fd1}, {0x9f1fc632, 0x2c860e87},
		{0x92d8d8a, 0x9a9dad78}, {0xf296854b, 0x9f01fe93}, {0x1e6f864, 0xef82d65b}, {0x6401eff8, 0xd6e65b82},
		{0xe2161381, 0x90a6db6c}, {0xc175e4b7, 0x62df328}, {0xb7c106e4, 0xf375282d}, {0xe4b7f306, 0x28c12d75},
		{0x53705dd8, 0xbe6c4292}, {0xd853be5d, 0x4270926c}, {0x5dd842be, 0x92536c70}, {0xbe5d9242, 0x6cd87053},
		{0x78407c94, 0x7c4a765f}, {0x94787c7c, 0x76405f4a}, {0x7c94767c, 0x5f784a40}, {0x7c7c5f76, 0x4a944078},
		{0xfd9725a4, 0xfd7d3528}, {0xa4fdfd25, 0x3597287d}, {0x25a435fd, 0x28fd7d97}, {0xfd252835, 0x7da497fd},
		{0x99a3da95, 0xa34c6cd1}, {0xe3e5fca2, 0x26e34534}, {0xa2e326fc, 0x45e534e3}, {0xfca24526, 0x34e3e3e5},
		{0xa4f5f8cb, 0x7450dab6}, {0xcba474f8, 0xdaf5b650}, {0xdd6fef89, 0x9e592d62}, {0x89dd9eef, 0x2d6f6259},
		{0x381b08a9, 0xb5502b7d}, {0xa938b508, 0x2b1b7d50}, {0xbda100ae, 0x686800}, {0xaebd0000, 0x68a10068},
		{0x7ae3594d, 0x9fe37112}, {0x1230e719, 0xd776ea9}, {0x19120de7, 0x6e30a977}, {0x887b37d0, 0xc6fdfeae},
		{0x809fa3b6, 0xa7ad523e}, {0xb680a7a3, 0x529f3ead}, {0xa3b652a7, 0x3e80ad9f}, {0xa7a33e52, 0xadb69f80},
		{0x5c271918, 0xa6aec901}, {0x185ca619, 0xc92701ae}, {0x1918c9a6, 0x15cae27}, {0xa61901c9, 0xae18275c},
		{0xebd931cc, 0x609f8a40}, {0x8d4541ae, 0x219fab46}, {0xae8d2141, 0xab45469f}, {0x41aeab21, 0x468d9f45},
		{0x9f0b7528, 0xc05e4474}, {0x289fc075, 0x440b745e}, {0x3486655f, 0xdfd9b5d2}, {0x5f34df65, 0xb586d2d9},
		{0x3c3d8dde, 0x35a9089a}, {0xde3c358d, 0x83d9aa9}, {0x8dde0835, 0x9a3ca93d}, {0x41d30503, 0xdcf6fd62},
		{0xe89e20cd, 0xc033d626}, {0xeba91325, 0xd542d0ce}, {0xfc5e073b, 0x4f69bb06}, {0x3bfc4f07, 0xbb5e0669},
		{0x38d72b8c, 0xda1bcd3}, {0xacf5cd18, 0x6af19272}, {0xe93e18f5, 0x45defefc}, {0xf5e94518, 0xfe3efcde},
		{0x115bef31, 0x58040b59}, {0x77fa81de, 0xc73bc68e}, {0xde77c781, 0xc6fa8e3b}, {0x81dec6c7, 0x8e773bfa},
		{0x5b1005a2, 0x30e9aded}, {0xa25b3005, 0xad10ede9}, {0x5a2ad30, 0xed5be910}, {0x3005edad, 0xe9a2105b},
		{0xd67407d5, 0xe611fe5e}, {0xd5d6e607, 0xfe745e11}, {0x7d5fee6, 0x5ed61174}, {0xe6075efe, 0x11d574d6},
		{0xcba645d7, 0x13cf2b47}, {0xd7cb1345, 0x2ba647cf}, {0x45d72b13, 0x47cbcfa6}, {0x1345472b, 0xcfd7a6cb},
		{0xb1a9c1c, 0xf897314}, {0x1c0b0f9c, 0x731a1489}, {0x9c1c730f, 0x140b891a}, {0xf9c1473, 0x891c1a0b},
		{0xd5f788c7, 0x65cd1e1e}, {0xc7d56588, 0x1ef71ecd}, {0x88c71e65, 0x1ed5cdf7}, {0x65881e1e, 0xcdc7f7d5},
		{0x2f8251a6, 0xfbe30494}, {0xa62ffb51, 0x48294e3}, {0x51a604fb, 0x942fe382}, {0x34f743cf, 0xf0e3a989},
		{0x46cd6d4e, 0x3c92d0b9}, {0x4e463c6d, 0xd0cdb992}, {0x6d4ed03c, 0xb94692cd}, {0x3c6db9d0, 0x924ecd46},
		{0xb9400bbf, 0x442b4490}, {0xbfb9440b, 0x4440902b}, {0xbbf4444, 0x90b92b40}, {0x440b9044, 0x2bbf40b9},
		{0x51954aff, 0xd36f5d1a}, {0xff51d34a, 0x5d951a6f}, {0x4aff5dd3, 0x1a516f95}, {0xd34a1a5d, 0x6fff9551},
		{0x7d1d28cf, 0xe84898a9}, {0xcf7de828, 0x981da948}, {0x28cf98e8, 0xa97d481d}, {0xe828a998, 0x48cf1d7d},
		{0x6c4c8942, 0x183b667d}, {0x426c1889, 0x664c7d3b}, {0x89426618, 0x7d6c3b4c}, {0x18897d66, 0x3b424c6c},
		{0xcd0a22d3, 0x310d4c5f}, {0xd3cd3122, 0x4c0a5f0d}, {0x22d34c31, 0x5fcd0d0a}, {0x31225f4c, 0xdd30acd},
		{0xff36e805, 0x39d1352d}, {0xe1000f00, 0x300ffce4}, {0xe1300f, 0xfc00e40f}, {0xf00fc30, 0xe4e10f00},
		{0x71711f25, 0x65be3882}, {0x2571651f, 0x387182be}, {0x12e83247, 0x5140b33d}, {0x47125132, 0xb3e83d40},
		{0xe1b184b, 0x732a1d51}, {0x4b0e7318, 0x1d1b512a}, {0x184b1d73, 0x510e2a1b}, {0x7318511d, 0x2a4b1b0e},
		{0x31f6c59c, 0x24f01dd7}, {0x9331d8f5, 0xf917d8f0}, {0xf593f9d8, 0xd831f017}, {0xd8f5d8f9, 0xf0931731},
		{0x913c8b3, 0x83d9e803}, {0xb30983c8, 0xe81303d9}, {0xc8b3e883, 0x309d913}, {0x83c803e8, 0xd9b31309},
		{0x3a4b2acd, 0x3e3d6f9f}, {0xcd3a3e2a, 0x6f4b9f3d}, {0xcbcd603e, 0xaf35c1af}, {0x3ecbaf60, 0xc1cdaf35},
		{0x1af93673, 0xef5df427}, {0x731aef36, 0xf4f9275d}, {0x3673f4ef, 0x271a5df9}, {0xef3627f4, 0x5d73f91a},
		{0x379824e5, 0xdb328af7}, {0xe537db24, 0x8a98f732}, {0x24e58adb, 0xf7373298}, {0xdb24f78a, 0x32e59837},
		{0x12522ff5, 0xbb94466b}, {0xf512bb2f, 0x46526b94}, {0x2ff546bb, 0x6b129452}, {0xbb2f6b46, 0x94f55212},
		{0x6e0e583f, 0xa125604e}, {0x3f6ea158, 0x600e4e25}, {0x583f60a1, 0x4e6e250e}, {0xa1584e60, 0x253f0e6e},
		{0xed550650, 0x5999deb1}, {0x50ed5906, 0xde55b199}, {0x650de59, 0xb1ed9955}, {0x5906b1de, 0x995055ed},
		{0x50fe47de, 0x51acb7c5}, {0xde505147, 0xb7fec5ac}, {0x47deb751, 0xc550acfe}, {0x5147c5b7, 0xacdefe50},
		{0x73475b07, 0x1d61293f}, {0x7731d5b, 0x29473f61}, {0x5b07291d, 0x3f736147}, {0x1d5b3f29, 0x61074773},
		{0x7424cbec, 0xb9b4068f}, {0xec74b9cb, 0x6248fb4}, {0xcbec06b9, 0x8f74b424}, {0xb9cb8f06, 0xb4ec2474},
		{0x1ae78e27, 0x91852109}, {0x271a918e, 0x21e70985}, {0x8e272191, 0x91a85e7}, {0x918e0921, 0x8527e71a},
		{0x6cbf6db6, 0xfa86a16}, {0xb66c0f6d, 0x6abf16a8}, {0x6db66a0f, 0x166ca8bf}, {0xf6d166a, 0xa8b6bf6c},
		{0xdc0afa92, 0x65e0fb92}, {0x92dc65fa, 0xfb0a92e0}, {0xfa92fb65, 0x92dce00a}, {0x65fa92fb, 0xe0920adc},
		{0x7c9b53a3, 0x894281ec}, {0xa37c8953, 0x819bec42}, {0x36315d69, 0xe6ee9efe}, {0x59e59eb, 0xf23e9384},
		{0xb7d87d20, 0xb309aa2a}, {0x20b7b37d, 0xaad82a09}, {0x7d20aab3, 0x2ab709d8}, {0xb37d2aaa, 0x920d8b7},
		{0x4c535f44, 0x2a4bf006}, {0x2e5abbd1, 0xf972836c}, {0x6744f6ad, 0xeff2d3c4}, {0x96ec3269, 0xf54f1d89},
		{0x8ecdbc4c, 0xf85894d5}, {0x4c8ef8bc, 0x94cdd558}, {0xb6906e6a, 0x2eebca11}, {0x4b5127eb, 0xd0779fcc},
		{0x1d63055a, 0xc5958a88}, {0x5a1dc505, 0x8a638895}, {0x55a8ac5, 0x881d9563}, {0xc505888a, 0x955a631d},
		{0x5755d0a2, 0xbb80475e}, {0xa257bbd0, 0x47555e80}, {0xd0a247bb, 0x5e578055}, {0xbbd05e47, 0x80a25557},
		{0x95b807cd, 0xa1c42bef}, {0xcd95a107, 0x2bb8efc4}, {0x7cd2ba1, 0xef95c4b8}, {0xa107ef2b, 0xc4cdb895},
		{0xcb7b3694, 0x5978db65}, {0x1f16c610, 0xd0a21ec0}, {0x101fd0c6, 0x1e16c0a2}, {0xc6101ed0, 0xc01fa216},
		{0x84fb091b, 0xad77c919}, {0xf0f00932, 0x42268651}, {0x2697a318, 0x92b50b12}, {0xc12e63bf, 0xcf2761ec},
		{0x10f6153c, 0x9bbbbfb6}, {0x4fd4c2cc, 0xffeaa62}, {0x9918df60, 0xed6f3ca9}, {0xbf19727e, 0xf6551b0},
		{0xed3c5395, 0x9f065591}, {0xe149a4d8, 0x88a3b70d}, {0x5de169ed, 0x13918500}, {0x7ce20a1b, 0xfbee65c0},
		{0xae77f16d, 0xfd76baa4}, {0x95ca1273, 0x6c2c56e0}, {0xf6958d5b, 0xf212688f}, {0x33796747, 0x7ae6e33e},
		{0x8e9c1b12, 0xacab6244}, {0x52e73b81, 0xb8f5ad7e}, {0x8fd55653, 0x5ba1e1f2}, {0xbc1a9fee, 0x2c4053a6},
	},
	{
		{0x21dc5eec, 0xfc775ba5}, {0xdcfc745f, 0x5ba526e9}, {0xddc00fdb, 0xa9305ecb}, {0x4a034cbc, 0xd6aed73f},
		{0x4d6ab4e, 0xd73f4cba}, {0xaf3cd204, 0xbed34f4e}, {0xa6ef5cfc, 0x5d2471db}, {0x3cbed4d3, 0x4f4eaa07},
		{0x2a50a33f, 0xad089a2}, {0xfd099bef, 0xc776fc04}, {0xd1a70a53, 0x3888a22a}, {0xe625839a, 0xcec84788},
		{0x22cecd80, 0x4788e39e}, {0xcf8ace23, 0x984580e6}, {0x7407c50b, 0xeef99cff}, {0x8b9842cd, 0x80e6ce27},
		{0x77b68cfa, 0xfb403a37}, {0x91643074, 0x3cf8fe31}, {0xaab9c59c, 0x5aecded0}, {0x5cf80ff4, 0x9f94b42a},
		{0xc6b732dc, 0x13200f7f}, {0x54d4ed6b, 0xc0496c6c}, {0x34f83afe, 0x8f7347b2}, {0x277c16b2, 0xd80f37c3},
		{0xb8316f99, 0x460baf25}, {0x3146096b, 0xaf25bf98}, {0xc8536db, 0x6710b09c}, {0xea138493, 0x66c29df2},
		{0x1366c382, 0x9df2ec92}, {0xc5f36214, 0x929b82ee}, {0x279ba941, 0x6dbe0837}, {0xf4929b63, 0x82eec215},
		{0xe3b202fa, 0x54a3c3e3}, {0xb254a203, 0xc3e3e2fb}, {0xa3e253b2, 0xfbc203e4}, {0x29acb943, 0xed27efe9},
		{0xabed24bf, 0xefe92941}, {0x27ebe9a9, 0x47ecb92d}, {0xe2fbc252, 0x3e4a3b3}, {0xe947ebec, 0xb92d21af},
		{0x11371a29, 0xa71f2fe5}, {0x31a71f1f, 0x2fe51229}, {0xad1a6366, 0x8ccd1ed4}, {0xc6d7adb2, 0x865d23a7},
		{0x796b7b12, 0xcc4eecf7}, {0x5ba286d5, 0xb527afc6}, {0xe22f29a7, 0x1d171937}, {0x4cf2c96b, 0x16eb7f7c},
		{0x4158dbea, 0x8549c5a8}, {0x3450803, 0x4575e800}, {0x4daa815b, 0xe9c0d845}, {0xc86bbb75, 0x48918738},
		{0x8637eff5, 0x7443d9be}, {0x6cff1b88, 0x93d71aca}, {0x70034340, 0x5ed0805}, {0x3b71854b, 0xb8c8906f},
		{0x1a94f9f5, 0x6db4053d}, {0x956db4fc, 0x53d19f2}, {0xb53d6a91, 0xf404fd1d}, {0xce49380d, 0x70c2e530},
		{0x4d70c13a, 0xe530c80e}, {0xc5357648, 0xae138c8}, {0x39f4056c, 0xfd1db295}, {0x300ae571, 0x38c8c64d},
		{0x710cfd5a, 0x346a2a0d}, {0xa346cfa, 0x2a0d7559}, {0x6304fc52, 0x75ec98e}, {0xaa205ba2, 0xf144fe03},
		{0x2dac3696, 0xcaf9a6fb}, {0x4602f223, 0xa4f85ba9}, {0xd5a2a34, 0xfd74690a}, {0xfefecdae, 0x91a4332a},
		{0x6841ecd5, 0x4ef1e1ac}, {0x1ee7b7eb, 0x120e9828}, {0xf1ad4844, 0xd1e1ec6e}, {0x2eaa1686, 0x775d4899},
		{0x3ddaf033, 0x49dfe278}, {0x6e019eb1, 0x3744f106}, {0xacd1e549, 0xec6ef041}, {0xda7b4dd8, 0x37e2f039},
		{0xc3578c93, 0x9567ae68}, {0xc7f1f7e6, 0xf7af4a28}, {0x606d0de6, 0x99c6b95c}, {0xf639de34, 0x73bfd40e},
		{0x3c73b9df, 0xd40ef636}, {0x8ac0205a, 0xc88adf79}, {0xaa2ef7f7, 0xe749f0c7}, {0xe37d471, 0xdef3be3c},
		{0x2d68876f, 0x4d12d980}, {0x6f4d1082, 0xd9802f6d}, {0x11874d6f, 0x6ad8802d}, {0x3ff3a2f0, 0x8eaeb730},
		{0xf08eaba6, 0xb7303af7}, {0xaf308ff2, 0xf6b3a03e}, {0x876adf48, 0x802d1569}, {0x32f6b08b, 0xa03eaff7},
		{0x295d323e, 0x7ebe589a}, {0x5e7ebd36, 0x589a2a39}, {0xb89e795a, 0x3e5d322e}, {0xe398d0a4, 0x48e0587c},
		{0x9c48e0d0, 0x587ce0a3}, {0xe07c4b98, 0xa058d4e0}, {0x9a3e5e7d, 0x322eb958}, {0x78a05c48, 0xd4e0e398},
		{0x40f7b8f6, 0x6e3eab2c}, {0xf66e3fbe, 0xab2c40f0}, {0x3b2e68f0, 0xf6afbc46}, {0x882414a7, 0x1d317fda},
		{0x7f871d4c, 0x49a7ba1e}, {0x37df1824, 0xa17c128d}, {0x28f6ae6f, 0xbc4638f3}, {0xdca17f1c, 0x128d3027},
		{0x6e866dcc, 0x927231e3}, {0x8492766a, 0x31e36dce}, {0x71e49685, 0xca366b6a}, {0x5a220481, 0x5dfdca20},
		{0x215dfa05, 0xca205c82}, {0xfa215a24, 0x85ca005d}, {0xe5ca3496, 0x6b6a7681}, {0x2485c95a, 0x5dfa22},
		{0x52eca8d3, 0x7ffa8e9a}, {0xeb7ffcaa, 0x8e9a50d2}, {0xfe9b7ae8, 0xd28caa57}, {0x44c0ed4a, 0x467bef41},
		{0xc24678eb, 0xef41454c}, {0x7f4244c5, 0x4be8e946}, {0x98d28b7c, 0xaa57faee}, {0x454bea40, 0xe9467cc7},
		{0x4b3263e9, 0xda1360c4}, {0x31da1263, 0x60c44beb}, {0x10c1db33, 0xeb62644a}, {0x126052f8, 0x6e9e6989},
		{0x606e9856, 0x698912fa}, {0x99886a62, 0xfe685116}, {0xc3eb61da, 0x644a1330}, {0x8afe6868, 0x51169a61},
		{0x1807fe7, 0x27080078}, {0x87270878, 0x7807e1}, {0x29ce89a9, 0x6ff9b740}, {0xf9c38c15, 0xf12b8b28},
		{0x959f41ea, 0x2389289}, {0x2b2df1c4, 0x138b88f9}, {0x7fe00720, 0x78070980}, {0x3a8a0599, 0xe8974192},
		{0xc0e8da89, 0x52587398}, {0xe95258d8, 0x7398c288}, {0x5b9950ea, 0x8870d8c2}, {0xafc8bec7, 0x84998ec7},
		{0xcf8498b9, 0x8ec7aec7}, {0xe12780ee, 0xb98fb62c}, {0x9a887150, 0xd8c258eb}, {0xc6c18f80, 0xbfac9fce},
		{0x4740981e, 0xcd984c1e}, {0x46cd9898, 0x4c1e401f}, {0x9c1ecf40, 0x18489e45}, {0x537a5cf9, 0xee69d1f1},
		{0x60e6d79, 0xa9f65d7b}, {0x69f1eb7c, 0xf9d25956}, {0x18184ec8, 0x9e459f44}, {0xf579ae0d, 0x7e5e6b01},
		{0xb7a7c93a, 0xeb98d779}, {0xa2eb9fc8, 0xd779b13f}, {0x9f7aefa1, 0x38d7c9b3}, {0x2454c7b9, 0x9729bed9},
		{0x51972cc1, 0xbed927bc}, {0x2ed99457, 0xb9bcc127}, {0x7938d2ef, 0xc9b39fa7}, {0xdfb9b994, 0xc1272c56},
		{0x7a32935c, 0xa7a895d9}, {0x34a7aa90, 0x95d97b5a}, {0xaddca233, 0x5892917f}, {0xc3007271, 0x29fb750a},
		{0x129f873, 0x750ac273}, {0xfd092b02, 0x737072c1}, {0xdb5894a2, 0x917faa35}, {0xa737128, 0x72c1fb05},
		{0x36f2ad8c, 0xca876ac8}, {0xf4ca82af, 0x6ac8358e}, {0x82cccef5, 0x8f6aa832}, {0x3dbff62d, 0x66f2828a},
		{0xbd66f7f2, 0x828a3e2d}, {0xf28d65be, 0x2a87f23e}, {0xcd8f6cca, 0xa83286f2}, {0x8e2a8567, 0xf23ef5ba},
		{0xd94a39fb, 0x83b98ea}, {0x4b083a3b, 0x98ead9f9}, {0x38eb0949, 0xfb9a3ad8}, {0x5831247d, 0xa763a5ce},
		{0x35a76123, 0xa5ce5c78}, {0x65cda034, 0x7ba1265f}, {0xe9fb9b0a, 0x3ad83948}, {0xcc7ba5a1, 0x265f6035},
		{0x710f384c, 0x2938d48c}, {0xc293f38, 0xd48c7049}, {0x3c8c2908, 0x48d73c71}, {0x6b55f8b5, 0x45b3607b},
		{0x5545b5fb, 0x607b68b3}, {0xb07d4350, 0xb365fb6d}, {0x8848d42f, 0x3c71390c}, {0x78b36545, 0xfb6db350},
		{0xd7d85497, 0x496e32f}, {0xdf049056, 0xe32fd497}, {0x932f07dc, 0x96e057d4}, {0x9c0cdf62, 0x151be44a},
		{0x5f91f49c, 0x202cf2cf}, {0x1c4a140f, 0x63e4da9d}, {0x2c96e700, 0x57d497db}, {0x4f3774f7, 0xf1b18aeb},
		{0xed56c150, 0x4905bd9b}, {0x504906c5, 0xbd9be955}, {0x5984d51, 0x55bec3e9}, {0x8fcb941b, 0x6172d5de},
		{0x4faa78ec, 0x4cb76193}, {0x21525f80, 0x32629afa}, {0x9955b84e, 0xc3e90555}, {0x6f7f969e, 0x233a27b5},
		{0xe4a66eaa, 0xc26477c5}, {0x5e83bcfe, 0x625a893f}, {0x67c2c4a6, 0xac766de2}, {0x2c531c44, 0xaad0ee28},
		{0x54aad318, 0xee282c44}, {0xd62cac54, 0x40eb182a}, {0x51775e50, 0x8db48373}, {0x2c40ecab, 0x182ad456},
		{0x823aaaf4, 0x512bdde}, {0x3c0512aa, 0xbdde82f2}, {0x15dc023a, 0xf2baae85}, {0x395dc77e, 0x266cad08},
		{0x5e266dc4, 0xad083f79}, {0x6d0e215f, 0x7cadc03e}, {0xdaf2bc02, 0xae85123d}, {0xf7cae25, 0xc03e695d},
		{0x868510f6, 0xf8b630}, {0x8600fd10, 0xb63080f6}, {0xa2cbc6db, 0x2e5bd9b4}, {0x92113432, 0x8f878049},
		{0xfe793b0f, 0x6609731d}, {0xdd6bbe48, 0xcc27d848}, {0x30f0b605, 0x1080fe86}, {0xc495a858, 0x9134bd18},
		{0x607ff553, 0x127ea616}, {0xf07b2a8d, 0x85f8cb93}, {0xe4ddddfd, 0xb087b0a9}, {0xc4451db8, 0x6f0a4d26},
		{0xdfdf732e, 0x3e71050}, {0xacf832ac, 0x8f69e29c}, {0x76b79e5, 0x4cc8c6fb}, {0x689c8c28, 0x2ef0b4f},
		{0x9b6162b7, 0x4ae5093}, {0x3bd73719, 0xf19bcb3a}, {0x6febb5d5, 0x2573bf8b}, {0xdc7ad6b, 0xf29739dc},
		{0x7162029d, 0x35e0d4ff}, {0x95655b12, 0x2474e0d8}, {0xdf909344, 0x7fb4ac6a}, {0x9add0f0f, 0x947eaab2},
	},
	{
		{0xfadd2937, 0x4ee7e3a2}, {0xe6b576b9, 0xfa501a65}, {0x67e3badd, 0x290ee2f7}, {0x25f69a7a, 0x7579e690},
		{0x9a7a7550, 0x39e5f6a6}, {0x76b9fa65, 0xd026b55a}, {0xdd4982f6, 0x5eee007e}, {0xe2e9238e, 0xdd377ae7},
		{0x7e3bb7e0, 0x27e84cdf}, {0xd676423c, 0x47312c1c}, {0xf856844d, 0x11528519}, {0x1cc22c07, 0x367c5671},
		{0x6c073671, 0x3c5cc216}, {0x23c471c, 0xf116766c}, {0x99c44511, 0x568d3852}, {0x5f77cce7, 0xfba03e28},
		{0xa1e7c7f1, 0x8c8b2183}, {0xa4fca5a1, 0x52e7c07f}, {0xd7da01d1, 0xbbbdb467}, {0x5e024b63, 0x62a6a76b},
		{0x96c079be, 0x193be0b5}, {0xe099007b, 0xfe35b996}, {0xe2d766f6, 0x8555ce2c}, {0xf47b9a3d, 0x91a7c1d7},
		{0x5d792dfc, 0xc18a304b}, {0x9b3614ef, 0x97509c24}, {0xca305d79, 0x2dc18b7c}, {0xa494dc17, 0x762f9b10},
		{0x1c177610, 0xafa494db}, {0x14ef9764, 0x909b361c}, {0xdb388584, 0xe06429b6}, {0xb6df041, 0xb93cdd4a},
		{0x1e1f1f17, 0xdd92a510}, {0x1f693f7f, 0x494d65ca}, {0xd2a51e1f, 0x1f1d9017}, {0x4a3f65c9, 0x693f5f4d},
		{0x65c9690d, 0x7f4a3f5f}, {0xff7f494a, 0xd5f6925}, {0x97de101f, 0x251f129d}, {0x901f251d, 0x9f17de12},
		{0xf97f2891, 0x498d38f8}, {0x9432e91d, 0x3e36bd6d}, {0x4d38f97f, 0x2889b8d1}, {0xada93d7e, 0x32dd1436},
		{0x58b75bfb, 0xe267964b}, {0x96627767, 0xbbcb5bd8}, {0x346668f6, 0xa568d31b}, {0x38e8b8c9, 0xbf11794d},
		{0x1a2baf40, 0x1a2840}, {0xaa448c39, 0xc6435ddb}, {0x542a4e2d, 0x420ac6df}, {0x449eb8d6, 0x5367f8dc},
		{0x5dc64483, 0x79db8c2a}, {0xaba21ecd, 0xf431bf7f}, {0xdf4e06c2, 0x2a6d540a}, {0x2f6840, 0x2b801a1a},
		{0xe029e8cf, 0x94ab6da7}, {0x6b861729, 0x867249c0}, {0xab6da029, 0xe8d4a7cf}, {0x405709c6, 0x4629abb2},
		{0x89c64632, 0x6980572b}, {0xd7298640, 0x726b8609}, {0x8fa027e8, 0xeda9eb54}, {0x67e8ed94, 0xa9cfa02b},
		{0xd1506baa, 0xc851a367}, {0x178a27f0, 0x1d5102dd}, {0xd1a35150, 0x6b8867ea}, {0x1d27c2dd, 0x4a301791},
		{0x748d2199, 0x57f7f66d}, {0xb657cd37, 0xd96d61b4}, {0x903af64c, 0x731827e2}, {0xa7eba348, 0x506ad151},
		{0x589074c1, 0x40f73dbf}, {0x33baea44, 0xc97550b4}, {0xaa778f0d, 0x63420f66}, {0x89ba2788, 0x33700cf5},
		{0xc1bf1781, 0xced3da6e}, {0x9a4eff13, 0xc1eed781}, {0x268f0f63, 0x778d6a42}, {0x4f637782, 0xd668f2a},
		{0x37bd7a51, 0x463f8fbf}, {0xa39dfea0, 0x77b1cef1}, {0x9cab3d73, 0x461abc64}, {0xd64456fb, 0xcc560102},
		{0x8ef79df1, 0xe071bea3}, {0xfea077b1, 0xb1e39dce}, {0x34ce35ca, 0xe303686f}, {0xbf3a4f86, 0x3d5177bf},
		{0x16cc017b, 0x6b7a6884}, {0x847575b9, 0x81ff9d17}, {0x7a6896cc, 0x16b443b}, {0x97b59d01, 0xf579847f},
		{0x5d01f57f, 0xb997b584}, {0x35b981d7, 0xbf84755d}, {0x7b56c401, 0x688c3a6b}, {0x440168ab, 0x4c3b56fa},
		{0xb2c4d151, 0xcaf3f5e9}, {0x224702c3, 0xe71cc685}, {0xf3f5f2c4, 0xd14ae991}, {0xc502c6a7, 0x703e25c},
		{0x46a7071c, 0xc3c502e2}, {0x82c3e705, 0x1ce24706}, {0xd1f2e991, 0x75c4f3ca}, {0xe99175ca, 0xc4d1f2f3},
		{0xf5596207, 0x87b371fd}, {0x38e98bfe, 0xd44120a5}, {0xb371f559, 0x6207bdc7}, {0x250be094, 0x69bef8c1},
		{0xe0946981, 0x3ee50bf8}, {0x624d3dd0, 0xf3fc38ea}, {0x87b57de2, 0x31d97347}, {0x7de231c7, 0x9947b573},
		{0x518f1b6e, 0x742493b3}, {0xaefee51, 0x2d11024}, {0x6493918f, 0x1b74336e}, {0x242e5002, 0xefd10ad1},
		{0xd002efd1, 0x11242e4a}, {0x2e5102e4, 0x110aefd0}, {0x2e51b35b, 0x538f24b4}, {0xb35b53b4, 0xf2e51a4},
		{0x5474d286, 0x975bffe5}, {0x5233df7a, 0xa26076a}, {0x9bffd474, 0xd2976546}, {0x2a5f474a, 0x33fa1226},
		{0x74a33e6, 0x3a2a5f52}, {0x5f7a0a2a, 0x661233c7}, {0x46946552, 0xbff4dbd7}, {0xe552bfd7, 0x74c6945b},
		{0x1b06225f, 0x598ed093}, {0xc374f34c, 0x48930297}, {0x4ed09b06, 0x2259931f}, {0x17f34288, 0xb4cc4353},
		{0x4288b4d3, 0xc57f343}, {0xb34c4897, 0xd30374c2}, {0x9f5b1322, 0x50860ed9}, {0xd3225099, 0x861f5b0e},
		{0xc003c03f, 0xc393843}, {0xaf895c59, 0x47ce1c60}, {0x39384003, 0xc00c03ff}, {0x209c5c47, 0xc9596f8e},
		{0xcf44ba0c, 0x91d4502c}, {0x5011c494, 0x4cacfa0f}, {0x4b7fcdba, 0x14e744d}, {0x3c0384c, 0x3ff0039},
		{0xc39cc614, 0x474a92c6}, {0x3c24cc76, 0x3d7e45f6}, {0x4a92c39c, 0xc60746d4}, {0x75cc7db1, 0x67093c07},
		{0x5fd64fe, 0x76360c7c}, {0xcc763d76, 0x3e7c24c5}, {0x544386c6, 0x12dcca87}, {0x86c612c7, 0x5cd4438a},
		{0xc260f200, 0xfa366cc4}, {0xcf734e8f, 0x8a9bd2e7}, {0xf66cc260, 0xf23a04c0}, {0xe7ce92ca, 0xb34f8f5b},
		{0x6bf2f358, 0xfabcd70}, {0xcd4fb2eb, 0xd830736b}, {0xc244f2, 0x2ce0f67a}, {0x44f22cfa, 0x20c0c276},
		{0x46bbcd89, 0xfd175cfe}, {0xccb94df6, 0xc922a63d}, {0xd75cc6bb, 0xcdbd3e49}, {0xbdcde609, 0x3976cca2},
		{0xa6093962, 0xb6fdcdcc}, {0xdf6c93d, 0xe28cb966}, {0x9c6be4d, 0x9cfbd77d}, {0x7e4d9cfd, 0x3bc9c697},
		{0x84aecbda, 0xd1a53d54}, {0x894fdba8, 0x56180393}, {0xe53d44ae, 0xcbd1949a}, {0x139b8396, 0xfe84958},
		{0x43960fd8, 0x28539b89}, {0x9ba85613, 0x98094fc3}, {0x9ac4948b, 0xfd6ee511}, {0x148bfd51, 0xaedac4a5},
		{0x7b5641ac, 0x77a65415}, {0x6b379414, 0x51edffb1}, {0x66543b56, 0x41b7956c}, {0xf1543f91, 0xf7946b2d},
		{0x3f91f7ad, 0xd471542b}, {0x941451f1, 0x6deb37bf}, {0xac7b5541, 0x94166677}, {0x55419437, 0x966c7b66},
		{0xdcc756cf, 0xca5841d1}, {0xed3b1d2e, 0x72c18923}, {0xd841dcc7, 0x56ca51cf}, {0xa3dd0932, 0xfb2e6d01},
		{0x932fb01, 0xae63dd2d}, {0x1d2e72e3, 0xc1ad3b09}, {0x4fdcd1d6, 0xc1c7584a}, {0x51d6c1ca, 0x474fdcd8},
		{0xc6a46382, 0x486149f9}, {0xaa2d9b03, 0xdb5aafc5}, {0x6149c6a4, 0x638879c2}, {0x859b2fdb, 0x6d83ea1a},
		{0x2fdb6d9a, 0x83c59b2a}, {0xdb03db45, 0x9aaa2daf}, {0x4246b9e3, 0x89e46148}, {0x79e389c8, 0x644246a1},
		{0xb7197ea4, 0xbef82482}, {0x10a8df22, 0x54e066fb}, {0xb824b719, 0x7ebec2a4}, {0x7b1f26d4, 0xe8e250a0},
		{0xbf8d8c57, 0x5a79bba7}, {0xe1016796, 0x7afc8fa4}, {0xe4b702be, 0xa499783e}, {0x2bea4be, 0xd964b738},
		{0x2decdf4a, 0xaa824836}, {0xdb0b96ae, 0xf47e5ca0}, {0x82482dec, 0xdf6ab60a}, {0x19314d7, 0xd10a92fc},
		{0xf119d13d, 0xab7bfcb4}, {0x6265bb0c, 0x9a7d53c7}, {0x8aadf61f, 0x482cc26a}, {0x761f482a, 0xaccaadc2},
		{0xf312d449, 0xfaf41de7}, {0x25568771, 0x416298e2}, {0x561323be, 0x2f253375}, {0xa20758c1, 0x56b16562},
		{0x58c156a2, 0xb1620765}, {0xc7714162, 0x22a55698}, {0x3563b36f, 0x133e1625}, {0x846da41b, 0x9a8bbaf2},
		{0x55eef417, 0x91e02895}, {0xf1336568, 0x41caee3b}, {0xa02895ee, 0xf411d557}, {0xfbe56e01, 0xf368710a},
		{0x2e01f34a, 0xe87be571}, {0x256841fb, 0xcaf1336e}, {0xd795d574, 0x28aee011}, {0x15742891, 0xeed795e0},
		{0x85b18407, 0xb43007e8}, {0x947c3c02, 0x4c9089a1}, {0xb007c5b1, 0x84342887}, {0x46613ec2, 0x46eb5df2},
		{0xc489a5e8, 0xc624ad42}, {0x7b304b98, 0xeff3c9d8}, {0xd972decd, 0xa5165e36}, {0x288407f4, 0x318785b0},
		{0x6c2fc65c, 0x9f83d954}, {0xc3785269, 0x362228ed}, {0x9893f530, 0xb303ffaa}, {0x647b4f14, 0xe567c195},
		{0x4017785a, 0x7b44e461}, {0x701f3882, 0x86fefb99}, {0xed843d85, 0x4f26eeef}, {0x2a664637, 0xd83b5bcf},
		{0xcf8cde59, 0xd1deb9b8}, {0x5f94b9ce, 0xe06e3d6b}, {0xb8257284, 0x9cdb0b15}, {0x9123a706, 0xc4ab2ad8},
		{0x7ca3f555, 0x94d6e878}, {0xe9af06a7, 0xfb8b1014}, {0xa92b9dfc, 0x5b7f5dae}, {0x23fda563, 0x56fc849a},
	},
	{
		{0xcfd280d3, 0x2f35abb5}, {0xd3abcf34, 0x812fb4d3}, {0xba773f1d, 0x17d6e949}, {0x2e8135aa, 0xd3b5cfd3},
		{0x76e9bbd7, 0x3f17491c}, {0x81cf2fb5, 0x34d3d3aa}, {0xe9487717, 0xbb3f1dd6}, {0xb2f77003, 0xf6ea4c17},
		{0xe2398960, 0xe6b3b211}, {0x39b3e2b3, 0x88e61160}, {0x13f4266, 0xfbf1ddbf}, {0xe788b3b3, 0x6011e238},
		{0x3fdd01f1, 0x42fbbe67}, {0x89e2e610, 0xb36039b3}, {0x688a9428, 0xcfc2b422}, {0x8ab469c2, 0x94ce2228},
		{0xa973e03, 0xfd27e52d}, {0x1b15353b, 0x5af0125b}, {0x8c64590c, 0x1d0f3e3f}, {0xdff1adcc, 0xb704c803},
		{0xec8d3e0e, 0xbfa3dcd1}, {0xf0c9df05, 0xacb603cd}, {0x8dddeda3, 0x3ebed00e}, {0xb42aae71, 0x6716bb37},
		{0x7cba84e1, 0x24d9b0a7}, {0xbbb17cd8, 0x8524a6e0}, {0xe60c5182, 0x5aebc96f}, {0x2484d9b0, 0xe0a77cbb},
		{0xdc9e6ea, 0x505b6f82}, {0x857d24a6, 0xd8e0bbb0}, {0xc96e0c5b, 0xe65182eb}, {0x2703214d, 0xb6d9c42c},
		{0xfa4a6b2e, 0x50fb49fb}, {0x4b49fafa, 0x6a51fb2e}, {0xbeec9528, 0x80f0f8f8}, {0x506afb49, 0x2ffbfa4a},
		{0xecf8bef0, 0x9480f928}, {0x6bfa51fa, 0xfb2e4b48}, {0xf8f8ec80, 0xbe9528f0}, {0xf928f894, 0xecbef080},
		{0xe9f1b5eb, 0x6ca19748}, {0xf196e8a1, 0xb56d49eb}, {0x8a4c69c7, 0xc7cbf944}, {0x3dde5ade, 0xc4b313bb},
		{0x4df88bca, 0x69c745c6}, {0xdf133cb2, 0x5ac5badf}, {0xf9444dc6, 0x8a69c7cb}, {0xb52b4698, 0xd9a33347},
		{0xce321aee, 0xdd522461}, {0xb29b3fc6, 0xe224f5c6}, {0xd142, 0xd15d7a}, {0x6fa18dfb, 0xfd5d10f6},
		{0x15c00d0, 0xd0017b42}, {0x1bcedc61, 0x52ee3224}, {0x6a105636, 0xfaa15271}, {0x11536aa0, 0x56fa7036},
		{0x4c33924e, 0x35c30b9}, {0x32314d5d, 0x9202b84e}, {0x7ca55b6d, 0x3f014f46}, {0x3935c30, 0x4eb94c32},
		{0xa54e7d01, 0x5b3f476c}, {0x934c02b9, 0x5c4e3231}, {0x4f46a53e, 0x7d5b6d01}, {0x476d4f5a, 0xa47d013f},
		{0x80ea8816, 0xe8bc513f}, {0xea5180bc, 0x88e93e16}, {0x56428d1b, 0x3e8a835d}, {0xbecb6b0d, 0xa5b2be69},
		{0x4283568a, 0x8d3f5d1a}, {0xcabfbfb3, 0x6ba4690c}, {0x835c433f, 0x568d1a8a}, {0x6398c13f, 0x1481d7b2},
		{0x264baa85, 0xa19dd752}, {0x419b8067, 0xac4dd13c}, {0xa07b9ed, 0xfac483a6}, {0x9e0f76bc, 0xcd277f8},
		{0x106b3479, 0x527b1bbc}, {0xe769ed3, 0x760df8bc}, {0x6b1a107b, 0x3553bc78}, {0x1bbc6b52, 0x1134787b},
		{0x3bd8e77, 0x8d1ceff5}, {0xde62b008, 0x16b222b7}, {0x8a31fc7d, 0xf9bdebd2}, {0x8d8f1cee, 0x77f503bd},
		{0x31ea8bbd, 0xfdf9d27c}, {0x8f038df5, 0x1c77bcef}, {0x9a30d5e3, 0x24e559eb}, {0x57181b43, 0x79a671ae},
		{0xcc0ffce8, 0xbc23abad}, {0xfabcc23, 0xfcbdace8}, {0xdb5bd344, 0x20b6600b}, {0xbdfc23aa, 0xe9adcc0e},
		{0x5a61dab7, 0xd2200b45}, {0xfdccbdac, 0x22e80fab}, {0x600b5a21, 0xdbd344b6}, {0xb4461d3, 0x5bdab620},
		{0x1f38e634, 0x29123816}, {0x38381f12, 0xe6281635}, {0x8e579faf, 0x4d96268a}, {0x28e71238, 0x34161f38},
		{0x56268f97, 0x9f4c8bae}, {0xe61e2817, 0x12353838}, {0x268a574c, 0x8f9faf96}, {0x8bae279e, 0x568f974c},
		{0xf6a20905, 0x29c74c5f}, {0xa34df7c6, 0x9285f04}, {0x3c3d9b8f, 0xefaacb10}, {0x879fe1c7, 0x531269ee},
		{0x3cca3dab, 0x9bef118e}, {0x9f7285f, 0xc704a34c}, {0xcb103dee, 0x3d9b8faa}, {0x118ecb9a, 0x3c3dabef},
		{0x88168881, 0x20577f72}, {0x177e8856, 0x89217280}, {0x73a1249d, 0x9a8c78db}, {0x2088577e, 0x81728817},
		{0xa079728d, 0x259ada9d}, {0x88892172, 0x5680177e}, {0x78dba19b, 0x73249c8c}, {0xda9c7925, 0xa1728d9a},
		{0xd051303b, 0x52919efb}, {0x519fd091, 0x3152fa3a}, {0x34badfff, 0x2aa3a694}, {0x5330919e, 0x3afbd051},
		{0xbba634a2, 0xdf2a95fe}, {0x31d152fa, 0x903a519f}, {0xa694bb2a, 0x34dffea3}, {0x95ffa6de, 0xba34a32a},
		{0x62449814, 0xbe1ba79a}, {0x45a6621a, 0x98bf9a14}, {0xfacc7684, 0x98d83112}, {0xbe981ba6, 0x159a6244},
		{0xcc30fad8, 0x76991284}, {0x9862bf9a, 0x1a1445a6}, {0x3112cc98, 0xfa7684d8}, {0x12843076, 0xccfad899},
		{0xca3e70e3, 0x57c4ae2}, {0x3e4acb7c, 0x7104e2e2}, {0xf861c9c2, 0x1e001e01}, {0xa26567d0, 0x7a808e24},
		{0x601ff801, 0xc81e01c2}, {0x648ea281, 0x667a25d0}, {0x1e00601f, 0xf9c9c200}, {0xd00a73a2, 0x6a5bfe6d},
		{0xb1ebf22f, 0xb1e12663}, {0x8b3849e0, 0x3bae63ed}, {0xa23a5496, 0x361ce630}, {0xb1f3e126, 0x2e63b1eb},
		{0x3ae6a21c, 0x54363096}, {0xf3b1b063, 0xe02feb27}, {0xe6303a36, 0xa254961c}, {0x3096e654, 0x3aa21c36},
		{0x7c54de97, 0x3e7b9a74}, {0x559a7c7a, 0xdf3e7496}, {0x7d1b366, 0x26130790}, {0x5ec1839b, 0x5e6a7d97},
		{0xd1060613, 0xb2279167}, {0xc07d5e6b, 0x835f979a}, {0x791d026, 0x7b36613}, {0x916707b3, 0xd0061227},
		{0xb6491531, 0xee65ca6f}, {0x49cbb665, 0x15ee6f30}, {0x4fe8bae7, 0xf235de6c}, {0xef1465cb, 0x306fb649},
		{0xe9de4e34, 0xbbf26ce7}, {0x15b7ee6e, 0x653049cb}, {0xde6de9f2, 0x4ebae635}, {0x6ce7debb, 0xe84e35f2},
		{0x42b0c01c, 0x9c4a7edd}, {0xb07f424a, 0xc09cdc1c}, {0xd68d29ea, 0xa425765e}, {0x9cc04a7e, 0x1cdd42b0},
		{0x8d76d625, 0x28a45fea}, {0xc1429cdc, 0x4a1cb07e}, {0x765e8ca4, 0xd729ea25}, {0x5feb7728, 0x8cd624a4},
		{0xa28f6ffd, 0x8b59bca0}, {0x8fbca359, 0x6f8aa1fc}, {0x63bd32a0, 0xabdab20d}, {0x8b6f59bd, 0xfca0a28f},
		{0xbcb363db, 0x32aa0ca1}, {0x6ea38aa1, 0x59fc8fbd}, {0xb20dbcab, 0x6332a1da}, {0xca0b333, 0xbd63daaa},
		{0x73960c49, 0x1f69d8e9}, {0x97d97368, 0xd1ee849}, {0x7e52c20e, 0x8ee63ab6}, {0x1e0d69d8, 0x48e97397},
		{0x523a7ee6, 0xc28eb60e}, {0xd731ee9, 0x684997d8}, {0x3ab6528e, 0x7ec20ee6}, {0xb60e3ac2, 0x527ee68e},
		{0x1edad57e, 0x2d516cd8}, {0xdb6c1f50, 0xd42cd97e}, {0x12430a4f, 0xce35231c}, {0x2cd5516d, 0x7ed81eda},
		{0x43221235, 0xbcf1c4e}, {0xd41e2cd9, 0x517edb6c}, {0x231c43ce, 0x130a4e35}, {0x1c4f230a, 0x421235cf},
		{0x12a70337, 0xd88546f9}, {0xa7471285, 0x3d8f936}, {0x25f7c124, 0x15b8cbf5}, {0xb3d7e47d, 0x27080b3c},
		{0xf6cb25b9, 0xc015f525}, {0xbad3cddd, 0x3dfc6c62}, {0xcbf5f615, 0x25c125b8}, {0xf524cbc1, 0xf725b815},
		{0x77a3f2e5, 0x6d85cb5}, {0xbe885497, 0xe00c98a6}, {0x55541241, 0xb16f66fa}, {0x64d3ea9e, 0x3b132dd8},
		{0x5566556e, 0x13b0fa41}, {0xed5bdfe5, 0xa788ce89}, {0x66fb55b0, 0x5412416f}, {0xfa416613, 0x54556fb0},
		{0x8a0b14c7, 0x112ab43b}, {0xab58b2b, 0x15103ac6}, {0x4fd7a0ef, 0x3f9896a2}, {0x11152ab4, 0xc63b8a0b},
		{0xdcd45dd7, 0x94236d20}, {0x158b103b, 0x2ac60ab5}, {0xf179299b, 0xaab0991d}, {0x7899f0b1, 0x29ab1d9b},
		{0x420e5771, 0xdf899b2b}, {0xf9b4388, 0x57df2b70}, {0xbc8f0144, 0xaaaf77a0}, {0xde57899b, 0x712b420f},
		{0x8f76bcaf, 0xaba144}, {0x5743df2b, 0x89700f9a}, {0x77a08eaa, 0xbd0144af}, {0xa1457700, 0x8ebcaeab},
		{0x1264844d, 0xca3e1e0}, {0x12375aef, 0x923309f6}, {0x3da1803f, 0x442d8c20}, {0xc77f9e4e, 0xc3d9825c},
		{0xa18c3c2d, 0x8144203f}, {0x4631256a, 0x16244d2f}, {0x8c21a144, 0x3d803e2d}, {0x6d28b2f1, 0xb6cb96f6},
		{0x49b11147, 0x6e1bc293}, {0xa72b3e0c, 0xab23da78}, {0xe4fc1eca, 0xa3617e32}, {0x1437f7dc, 0xcb80f9c4},
		{0xbec1dade, 0x79533231}, {0xd3da2723, 0xa00bbc2}, {0x85981ffd, 0x54c49fa9}, {0x2a793777, 0x7f6c21ec},
		{0x770371eb, 0x5afca5ce}, {0x36255956, 0xc4891d38}, {0xce8ef5cd, 0xc67c66f2}, {0x3fdc5880, 0xa74d7835},
		{0x1ab7e424, 0xd11fed2b}, {0xaca6b743, 0xc3e51faa}, {0x24e6d858, 0xadc12b94}, {0xe2dbfaed, 0x75495cef},
	},
	{
		{0xa4097da6, 0x9e9d5e79}, {0x569dae7e, 0x997409ad}, {0x9979ad5d, 0xae7e9406}, {0xa9a69e9d, 0x540e797d},
		{0x1fb75260, 0xbd97bb80}, {0xb9f8ba48, 0xe3b74dde}, {0xe8beb74a, 0x4dd3b9f8}, {0xbdd9f8ee, 0xb74a43b8},
		{0x9c47308b, 0x1cd9f15}, {0x9b008f11, 0xc73c459d}, {0x7359d90, 0x8f11cc4b}, {0x859b01cd, 0x9c4f1730},
		{0x14a67111, 0x4455a34e}, {0x8a17ddf3, 0x39fee80f}, {0x37df8eed, 0xf809fa13}, {0x467e15a1, 0x134454a1},
		{0xdad78092, 0xd8d8a9a9}, {0x65b82640, 0x1eff8d6e}, {0x1fe93f29, 0x6854b9f0}, {0x2d65b01e, 0x6f864ef8},
		{0x8b38b5d9, 0xbda15573}, {0x75fd1ee6, 0x8f6469f0}, {0x60e879f1, 0xfc6322c8}, {0x19f5f680, 0x746eef6d},
		{0xc4292537, 0x5dd8be6}, {0x87053be5, 0xd92426cd}, {0x926cd85, 0x3be5d427}, {0x36c705dd, 0x842be925},
		{0x6db6ce21, 0x6138190a}, {0x5282db7c, 0x106e4f37}, {0x12d75e4b, 0x7f30628c}, {0xdf328c17, 0x5e4b7062},
		{0xd3528fd9, 0x725a4fd7}, {0x497fdfd2, 0x528357da}, {0x7287da4f, 0xdfd25359}, {0xd7d9725a, 0x435fd28f},
		{0xa765f784, 0x7c947c4}, {0x84a407c9, 0x4767c5f7}, {0x440787c7, 0xc5f764a9}, {0x5f4a947, 0x87c7c764},
		{0xdab6a4f, 0x5f8cb745}, {0xf625989d, 0xd9eef2d6}, {0x5b650cba, 0x474f8daf}, {0x92d62dd6, 0xfef899e5},
		{0xc6cd199a, 0x3da95a34}, {0x534e3a2e, 0x326fc45e}, {0x3e3e5fca, 0x2452634e}, {0x34534e3e, 0x5fca226e},
		{0x371127ae, 0x3594d9fe}, {0xdfeae887, 0xb37d0c6f}, {0x76ea9123, 0xe7190d7}, {0xa977191, 0x20de76e3},
		{0x2b7d381, 0xb08a9b55}, {0x86800bda, 0x100ae006}, {0x10068aeb, 0xd000068a}, {0xb7d50a93, 0x8b5082b1},
		{0xec9015c2, 0x71918a6a}, {0x8275ca61, 0x901c9ae1}, {0x701ae185, 0xca619c92}, {0xcae27191, 0x8c9a6015},
		{0xd523e809, 0xfa3b6a7a}, {0xad9fa3b, 0x652a73e8}, {0x69f80a7a, 0x33e52adb}, {0xf3eadb68, 0xa7a3529},
		{0xe44749f0, 0xb7528c05}, {0x6d2d95f3, 0x4df65b58}, {0xb745e289, 0xfc075440}, {0x9b5d2348, 0x6655fdfd},
		{0xf8a40ebd, 0x931cc609}, {0x5469fae8, 0xd2141ab4}, {0xd9f4541a, 0xeab21468}, {0xfab468d4, 0x541ae219},
		{0x3d626e89, 0xe20cdc03}, {0xe06693bf, 0xc4f07bb5}, {0x2d0ceeba, 0x91325d54}, {0x9bb06fc5, 0xe073b4f6},
		{0x9089a3c3, 0xd8dde35a}, {0xca93d8dd, 0xe08359a3}, {0x6fd6241d, 0x30503dcf}, {0xd9aa9de3, 0xc358d083},
		{0x40b59115, 0xbef31580}, {0x73bfa81d, 0xec6c78e7}, {0xbc68e77f, 0xa81dec73}, {0xa8e3bde7, 0x7c781c6f},
		{0x1bcd338d, 0x72b8c0da}, {0xefefce93, 0xe18f545d}, {0xefcdef5e, 0x94518fe3}, {0x19272acf, 0x5cd186af},
		{0x1fe5ed67, 0x407d5e61}, {0x574d6e60, 0x75efe11d}, {0x45e11d5d, 0x6e607fe7}, {0x6117407d, 0x5fee65ed},
		{0x9aded5b1, 0x5a230e}, {0xbe91005a, 0x2ad30ed5}, {0x2105b300, 0x5edade9a}, {0xede9a25, 0xb3005ad1},
		{0x973140b1, 0xa9c1c0f8}, {0xc1a0b0f9, 0xc1473891}, {0xa14891c0, 0xb0f9c731}, {0xb891a9c1, 0xc730f140},
		{0xf2b47cba, 0x645d713c}, {0xbcfa645d, 0x72b1347c}, {0x7a6cb134, 0x5472bcfd}, {0x647cfd7c, 0xb13452ba},
		{0x304942f8, 0x251a6fbe}, {0x3a98934f, 0x743cff0e}, {0x294e3a62, 0xffb51048}, {0xfe38251a, 0x604fb942},
		{0xd1e1ed5f, 0x788c765c}, {0x5cdf788c, 0x71e651ed}, {0x7f7d5658, 0x81e1ecdc}, {0x71ecdc7d, 0x565881ef},
		{0xb4490b94, 0xbbf442}, {0xf40b9440, 0xb90442bb}, {0x902bbfb, 0x9440b444}, {0x92b400bb, 0xf444490b},
		{0x2d0b946c, 0xd6d4e3c9}, {0x692cd6d4, 0xed03cb94}, {0xecd463c6, 0xdb9d0924}, {0xdb9924e4, 0x63c6dd0c},
		{0x898a97d1, 0xd28cfe84}, {0xf1d7de82, 0x8a99848c}, {0xda948cf7, 0xde828981}, {0xd481d28c, 0xf98e8a97},
		{0xf5d1a519, 0x54affd36}, {0x16f954af, 0xf5dd31a5}, {0xf9551d34, 0xa1a5d6ff}, {0x51a6fff5, 0x1d34a5d9},
		{0xd4c5fcd0, 0xa22d3310}, {0x30acd312, 0x25f4c0dd}, {0xa5f0dd3c, 0xd31224c0}, {0xd0d0a22d, 0x34c315fc},
		{0xb667d6c4, 0xc8942183}, {0xc3b4c894, 0x266187d6}, {0x24c6c188, 0x97d663b4}, {0xc7d3b426, 0xc1889664},
		{0xe3882717, 0x11f2565b}, {0x83d40471, 0x25132b3e}, {0x182be257, 0x1651f387}, {0xb33d12e, 0x83247514},
		{0x1352dff3, 0x6e80539d}, {0xe40f00e, 0x1300ffc0}, {0x10f000f0, 0xfc30e4e}, {0xffce4e10, 0xf00300},
		{0x1dd731f, 0x6c59c24f}, {0x31731d8f, 0x5d8f9f09}, {0x7d8f0933, 0x1d8f5f91}, {0x1f017f59, 0x3f9d8d83},
		{0xa1d510e1, 0xb184b732}, {0xe2a1b184, 0xb1d73510}, {0xb1b0e731, 0x8511d2a4}, {0xb512a4b0, 0xe73181d1},
		{0xd6f9f3a4, 0xb2acd3e3}, {0xdaf353ec, 0xbaf60c1c}, {0xb9f3dcd3, 0xa3e2a6f4}, {0x5c1afcbc, 0xd603eaf3},
		{0x9e803091, 0x3c8b383d}, {0x9d913c8b, 0x3e883030}, {0x3130983c, 0x803e8d9b}, {0x303d9b30, 0x983c8e81},
		{0x28af7379, 0x824e5db3}, {0x59837db2, 0x4f78a32e}, {0x8f732e53, 0x7db248a9}, {0x7329824e, 0x58adbf73},
		{0xdf4271af, 0x93673ef5}, {0xa5df9367, 0x3f4ef271}, {0x3f91aef3, 0x627f45d7}, {0x9275d731, 0xaef36f4f},
		{0x5604e6e0, 0xe583fa12}, {0xf0e6ea15, 0x84e60253}, {0xe4e253f6, 0xea158600}, {0xe250e583, 0xf60a14e6},
		{0x4466b125, 0x22ff5bb9}, {0x294522ff, 0x546bb6b1}, {0x55212bb2, 0xf6b4694f}, {0x26b94f51, 0x2bb2f465},
		{0xcb7c550f, 0xe47de51a}, {0xefe50514, 0x7c5b7acd}, {0xec5acde5, 0x5147b7f}, {0xacfe47d, 0xeb751c55},
		{0x9deb1ed5, 0x50650599}, {0xd9955065, 0xde59b1e}, {0x55ed590, 0x6b1de995}, {0x5b19950e, 0xd5906de5},
		{0x4068f742, 0x4cbecb9b}, {0xc2474b9c, 0xb8f06b4e}, {0x48fb4ec7, 0x4b9cb062}, {0x4b424cbe, 0xc06b98f7},
		{0x1293f734, 0x75b071d6}, {0x361475b0, 0x7291d3f7}, {0x747731d5, 0xb3f29610}, {0x73f61077, 0x31d5b294},
		{0x86a166cb, 0xf6db60fa}, {0x6bf6c0f6, 0xd166aa8b}, {0xf16a8b66, 0xc0f6d6ab}, {0xca8bf6db, 0x66a0f166},
		{0x521091ae, 0x78e27918}, {0xa85e78e2, 0x72191091}, {0x7e71a918, 0xe0921852}, {0x70985271, 0xa918e21e},
		{0x281ec7c9, 0xb53a3894}, {0xe9384059, 0xe59ebf23}, {0xbec42a37, 0xc8953819}, {0xe9efe363, 0x15d69e6e},
		{0xfb92dc0, 0xafa9265e}, {0xce00afa9, 0x2fb6592d}, {0x20adc65f, 0xa92fbe09}, {0xa92e092d, 0xc65fafb0},
		{0xbf0064c5, 0x35f442a4}, {0xf1d8996e, 0xc3269f54}, {0x2836c2e5, 0xabbd1f97}, {0x2d3c4674, 0x4f6adeff},
		{0x9aa2ab7d, 0x87d20b30}, {0x709d87d2, 0xaab32ab}, {0xd8b7b37, 0xd2aaa092}, {0x82a0920b, 0x7b37daad},
		{0x58a881d6, 0x3055ac59}, {0xa631dc50, 0x5888a955}, {0x388955a1, 0xdc5058a6}, {0xd9563055, 0xa8ac5881},
		{0x894d58ec, 0xdbc4cf85}, {0xbca11b69, 0x6e6a2ee}, {0x79fcc4b5, 0x127ebd07}, {0xdd5584c8, 0xef8bc94c},
		{0x42bef95b, 0x807cda1c}, {0xdb895a10, 0x7ef2bc4c}, {0x8efc4cd9, 0x5a1072bb}, {0x5c4b807c, 0xd2ba1ef9},
		{0x475e575, 0x5d0a2bb8}, {0x78055d0a, 0x247bb5e5}, {0x25557bbd, 0x5e4780a}, {0x55e80a25, 0x7bbd0475},
		{0x7c91984f, 0xb091bad7}, {0x761ecc12, 0xe63bfcf2}, {0x68651f0f, 0x932422}, {0x50b12269, 0x7a31892b},
		{0x8db65cb7, 0xb3694597}, {0x6c0a2101, 0xfd0c61e1}, {0xfa216c61, 0x1ed0c01}, {0x21ec01f1, 0x6c610d0a},
		{0x65591ed3, 0xc53959f0}, {0xe65c07ce, 0x20a1bfbe}, {0x3b70de14, 0x9a4d888a}, {0x185005de, 0x169ed139},
		{0xbbfb610f, 0x6153c9bb}, {0xf3ca9991, 0x8df60ed6}, {0x551b0bf1, 0x9727e0f6}, {0xeaa624fd, 0x4c2cc0ff},
		{0xb62448e9, 0xc1b12aca}, {0x53a6bc1, 0xa9fee2c4}, {0x5ad7e52e, 0x73b81b8f}, {0x1e1f28fd, 0x556535ba},
		{0x6baa4ae7, 0x7f16dfd7}, {0x2688ff69, 0x58d5bf21}, {0x6e33e337, 0x967477ae}, {0xc56e095c, 0xa12736c2},
	},
	{
		{0xf4cba04d, 0x6ab4ed73}, {0xeaa073cb, 0xed4d34f4}, {0x34f4eaf3, 0xcd204bed}, {0x471dba6e, 0xf5cfc5d2},
		{0x75ba521d, 0xc5eecfc7}, {0x5ecbddc, 0xfdba93}, {0xed73f4a0, 0x34cbcd6a}, {0x526e9dcf, 0xc745f5ba},
		{0x8e39e22c, 0xecd80478}, {0x6ce278b9, 0x842cd80e}, {0x580e6cf8, 0xace23984}, {0x99cff740, 0x7c50beef},
		{0x89a22a5, 0xa33f0ad}, {0x8a22ad1a, 0x70a53388}, {0x84788e62, 0x5839acec}, {0x6fc04fd0, 0x99befc77},
		{0xf7fc6b, 0x732dc132}, {0xf37c3277, 0xc16b2d80}, {0x96c6c54d, 0x4ed6bc04}, {0x347b234f, 0x83afe8f7},
		{0x3a3777b, 0x68cfafb4}, {0xcded0aab, 0x9c59c5ae}, {0x4b42a5cf, 0x80ff49f9}, {0x8fe31916, 0x430743cf},
		{0x2ec92136, 0x6c3829df}, {0xec215f49, 0x29b6382e}, {0xb82eec5f, 0x36214929}, {0xe0837279, 0xba9416db},
		{0xbaf25b83, 0x16f99460}, {0xb09c0c8, 0x536db671}, {0x29df2ea1, 0x3849366c}, {0x5bf98314, 0x6096baf2},
		{0x92941abe, 0xd24bfefe}, {0xd21afe94, 0x7ebecb92}, {0xcb92d27e, 0xbe9a947e}, {0x4a3b3e2f, 0xbc25203e},
		{0x3c3e3e3b, 0x202fa54a}, {0x203e4a3e, 0x253b2fbc}, {0x7efe929a, 0xcb943ed2}, {0x3e2fbb25, 0x4a203c3e},
		{0xeecf7796, 0xb7b12cc4}, {0xb7f7c4cf, 0x2c96b16e}, {0x7afc65ba, 0x286d5b52}, {0x71937e22, 0xf29a71d1},
		{0xf2fe5113, 0x71a29a71}, {0xd1ed4ad1, 0xa63668cc}, {0xd23a7c6d, 0x7adb2865}, {0x5122931a, 0x71f1f2fe},
		{0x3d9be863, 0x7eff5744}, {0x8906f3b7, 0x1854bb8c}, {0x71aca6cf, 0xf1b8893d}, {0xd0805700, 0x3434005e},
		{0x9c5a8415, 0x8dbea854}, {0xd8454da, 0xa815be9c}, {0x18738c86, 0xbbb75489}, {0x5e800034, 0x50803457},
		{0xc80e4d7, 0xc13ae53}, {0x8c64d300, 0xae57138c}, {0x138c8c53, 0x576480ae}, {0xdb29539f, 0x4056cfd1},
		{0x4053d1a9, 0x4f9f56db}, {0x4fd1db53, 0xd6a91f40}, {0x2e530ce4, 0x9380d70c}, {0xd19f2956, 0xdb4fc053},
		{0x9a6fb2da, 0xc3696caf}, {0x4332afef, 0xecdae91a}, {0x85ba9460, 0x2f223a4f}, {0x4690a0d5, 0xa2a34fd7},
		{0xa2a0d710, 0xcfd5a346}, {0xec98e630, 0x4fc52075}, {0x4fe03aa2, 0x5ba2f14}, {0xd75590a3, 0x46cfa2a0},
		{0xfe2783dd, 0xaf03349d}, {0x2f039da7, 0xb4dd837e}, {0x4f1066e0, 0x19eb1374}, {0xef041acd, 0x1e549ec6},
		{0x1e1ac684, 0x1ecd54ef}, {0x1ec6ef1a, 0xd4844d1e}, {0xd48992ea, 0xa1686775}, {0xe98281ee, 0x7b7eb120},
		{0xef6363c7, 0x3b9dfd40}, {0x3be3c0e3, 0x7d471def}, {0xadf798ac, 0x205ac88}, {0x9f0c7aa2, 0xef7f7e74},
		{0x7ae68c35, 0x78c93956}, {0x6b95c606, 0xd0de699c}, {0xfd40ef63, 0x9de3473b}, {0xf4a28c7f, 0x1f7e6f7a},
		{0x3af7f08, 0xeaba6b73}, {0xeaff732f, 0x6b08ba03}, {0x3a03eaf3, 0x8ff2f6b}, {0xd1569876, 0xadf48802},
		{0x2d9802d6, 0x8876f4d1}, {0x8802d118, 0x74d6f6ad}, {0xeb7303ff, 0x3a2f08ea}, {0x2f6d6f4, 0xd1082d98},
		{0xce0a39c4, 0x8e0d0587}, {0xe39878a, 0x5c48d4e}, {0x8d4e0e07, 0xc4b98a05}, {0xeb9589a3, 0xe5e7d322},
		{0xe589a295, 0xd323e7eb}, {0xd322eb89, 0xe795a3e5}, {0x587ce39, 0x8d0a448e}, {0xa2a395e7, 0xebd36589},
		{0x7ba1e7f8, 0x71d4c49a}, {0xd3027dca, 0x17f1c128}, {0xc128d37d, 0xf1824a17}, {0x638f328f, 0x6ae6fbc4},
		{0xeab2c40f, 0x7b8f66e3}, {0xfbc463b2, 0xe68f0f6a}, {0x17fda882, 0x414a71d3}, {0xc40f0f66, 0xe3fbeab2},
		{0x5c82215, 0xdfa05ca2}, {0xdfa22248, 0x5c95a005}, {0xa005dfa2, 0x15a2485c}, {0xa7681e5c, 0xa34966b6},
		{0x231e36e8, 0x66dcc927}, {0x66b6a71e, 0x49685ca3}, {0xdca205a2, 0x204815df}, {0x36dce849, 0x2766a31e},
		{0x1454cc24, 0x678ebef4}, {0x67cc7454, 0xbea40e94}, {0x8e9467f4, 0x244c54be}, {0x7faee98d, 0x28b7caa5},
		{0xa8e9a52e, 0xca8d37ff}, {0xcaa57fe9, 0xb7ae8d28}, {0xbef4144c, 0xed4a467}, {0xa50d2eb7, 0xffcaa8e9},
		{0x912fa606, 0xe9856698}, {0x69a618af, 0xe6868511}, {0x85116998, 0x86a62fe6}, {0xa1330c3e, 0xb61da644},
		{0x360c44b3, 0x263e9da1}, {0x2644a10c, 0x1db33eb6}, {0xe6989126, 0x52f86e9}, {0x44beb31d, 0xa126360c},
		{0x89289959, 0xf41ea023}, {0x741923a8, 0xa0599e89}, {0xb88f92b2, 0xdf1c4138}, {0x709807fe, 0x720780},
		{0x80078018, 0x7fe7270}, {0x9b74029c, 0xe89a96ff}, {0xb8b28f9c, 0x38c15f12}, {0x807e1872, 0x70878007},
		{0x7aec7cf8, 0x498b98ec}, {0xc9fcec6c, 0x18f80bfa}, {0xfb62ce12, 0x780eeb98}, {0x258eb9a8, 0x87150d8c},
		{0x87398c0e, 0x8da89525}, {0xd8c25b9, 0x950ea887}, {0x98ec7afc, 0x8bec7849}, {0x8c288e95, 0x258d8739},
		{0x65d7b060, 0xe6d79a9f}, {0xe6b01f57, 0x9ae0d7e5}, {0x2595669f, 0x1eb7cf9d}, {0x59f44181, 0x84ec89e4},
		{0x84c1e474, 0x981ecd9}, {0x89e459c1, 0xecf40184}, {0x9d1f1537, 0xa5cf9ee6}, {0xe401f46c, 0xd98984c1},
		{0x927bc519, 0x72cc1bed}, {0x72c56dfb, 0x9b994c12}, {0xcc1272ed, 0x99457b9b}, {0x39fa7793, 0x8d2efc9b},
		{0x8d779b7a, 0x7c93aeb9}, {0x7c9b39f7, 0xaefa138d}, {0x9bed9245, 0x4c7b9972}, {0x9b13fa2e, 0xb9fc8d77},
		{0xac273012, 0x9f873750}, {0x1fb050a7, 0x3712872c}, {0x72c1fd0, 0x92b02737}, {0xfaa35db5, 0x894a2917},
		{0x895d97a3, 0x2935ca7a}, {0x2917fadd, 0xca233589}, {0xb750ac30, 0x727129f}, {0x97b5a34a, 0x7aa9095d},
		{0xa3e2dbd6, 0x6f7f2828}, {0xef5ba8e2, 0xa8567f23}, {0x7f23ef28, 0xd65be2a8}, {0x286f2cd8, 0xf6ccaa83},
		{0x76ac836f, 0x2ad8cca8}, {0xaa83282c, 0xccef58f6}, {0x2828a3db, 0xff62d66f}, {0x8358ef4c, 0xa82af6ac},
		{0xe5c7835a, 0x76123a5c}, {0xf6035cc7, 0xba5a1265}, {0x1265f65c, 0xda0347ba}, {0x83948e9f, 0xb9b0a3ad},
		{0xb98ead94, 0xa39fb083}, {0xa3ad838e, 0xb0949fb9}, {0x3a5ce583, 0x1247da76}, {0xad9f94b0, 0x83a3b98e},
		{0xb68b3554, 0x5b5fb607}, {0xdb35078b, 0x36545fb6}, {0x5fb6db07, 0xd4350b36}, {0x1390c884, 0x8d42f3c7},
		{0x8d48c710, 0xf384c293}, {0x73c713c8, 0xc290848d}, {0x3607b6b5, 0x5f8b545b}, {0xc70490c2, 0x93f38d48},
		{0xcf2cf5f9, 0x1f49c202}, {0x18aeb4f3, 0x774f7f1b}, {0x4da9d1c4, 0xa140f63e}, {0x497db2c9, 0x6e70057d},
		{0x6e32fd7d, 0x85497049}, {0x57d4932, 0xf07dc96e}, {0xbe44a9c0, 0xcdf62151}, {0xfd497df0, 0x49056e32},
		{0x761934fa, 0xa78ec4cb}, {0xa27b56f7, 0xf969e233}, {0x29afa215, 0x25f80326}, {0x90555995, 0x5b84ec3e},
		{0x5bd9bed5, 0x6c150490}, {0xec3e9059, 0x84d5155b}, {0x2d5de8fc, 0xb941b617}, {0xbe955504, 0x906c5bd9},
		{0x82c4454a, 0xad318ee2}, {0xad4562c4, 0xecab182}, {0xb182ad62, 0xcac5440e}, {0x48373517, 0x75e508db},
		{0x477c5e4a, 0x66eaac26}, {0x66de267c, 0x2c4a6ac7}, {0xee282c5, 0x31c44aad}, {0xa893f5e8, 0x3bcfe625},
		{0x83f795e2, 0x66dc4ad0}, {0xe695d0f7, 0xcae25c03}, {0xdc03e6d0, 0xe215f7ca}, {0x5123ddaf, 0x2bc02ae8},
		{0x2bdde823, 0xaaaf4051}, {0xaae8515d, 0xc023af2b}, {0xcad08395, 0xdc77e266}, {0xe82f23c0, 0x512aabdd},
		{0x9731dfe7, 0x93b0f660}, {0x4bd18c49, 0x5a858913}, {0x7d848dd6, 0xbbe48cc2}, {0xfe8630f, 0xb605108},
		{0x8b630868, 0x510f600f}, {0xbd9b4a2c, 0xbc6db2e5}, {0x78049921, 0x134328f8}, {0x80f6860, 0xfd10b63},
		{0x71050dfd, 0xf732e03e}, {0xf0b4f689, 0xc8c2802e}, {0x9e29cacf, 0x832ac8f6}, {0x8c6fb076, 0xb79e54cc},
		{0xea616607, 0xff553127}, {0x7b0a9e4d, 0xdddfdb08}, {0xa4d26c44, 0x51db86f0}, {0x8cb93f07, 0xb2a8d85f},
		{0xd4ff716, 0x2029d35e}, {0xeaab29ad, 0xd0f0f947}, {0x4e0d8956, 0x55b12247}, {0x4ac6adf9, 0x93447fb},
		{0xe50939b6, 0x162b704a}, {0x3bf8b6fe, 0xbb5d5257}, {0x739dc0dc, 0x7ad6bf29}, {0xbcb3a3bd, 0x73719f19},
	},
	{
		{0x5f6a69a7, 0xa755039e}, {0x77ae7e2e, 0x9238edd3}, {0x6b55a76b, 0x9fa65d02}, {0xe007edd4, 0x982f65ee},
		{0x7e3a2fad, 0xd29374ee}, {0xee2f767e, 0x3badd290}, {0x9e69025f, 0x69a7a757}, {0x1a65e6b, 0x576b9fa5},
		{0xcc2166c0, 0x736713c5}, {0x3e285f7, 0x7cce7fba}, {0x6766c023, 0xc471cf11}, {0xd385299c, 0x44511568},
		{0x84cdf7e3, 0xbb7e027e}, {0x28519f85, 0x6844d115}, {0xc56711cc, 0x22c07367}, {0x12c1cd67, 0x6423c473},
		{0xbe0b596c, 0x79be193}, {0x7c1d7f47, 0xb9a3d91a}, {0x5b996e09, 0x9007bfe3}, {0x5ce2ce2d, 0x766f6855},
		{0xb2183a1e, 0x7c7f18c8}, {0xdb467d7d, 0xa01d1bbb}, {0x6a76b5e0, 0x24b6362a}, {0x7c07fa4f, 0xca5a152e},
		{0x494db1c1, 0x77610afa}, {0xcdd4a0b6, 0xdf041b93}, {0xb361c14e, 0xf9764909}, {0x429b6db3, 0x88584e06},
		{0xa304b5d7, 0x92dfcc18}, {0x18b7cca3, 0x5d792dc}, {0xf9b10a49, 0x4dc17762}, {0x9c249b3, 0x614ef975},
		{0xa3f5f65c, 0x9690d7f4}, {0x7de12901, 0xf251d9f1}, {0xf6925ff7, 0xf494a0d5}, {0xf129d97d, 0xe101f251},
		{0x2a5101e1, 0xf1f17dd9}, {0xd9017d2a, 0x51e1f1f1}, {0xf5f4d4a3, 0xf65c9693}, {0xd65ca1f6, 0x93f7f494},
		{0x7964b58b, 0x75bfbe26}, {0x1794d38e, 0x8b8c9bf1}, {0xb5bd8966, 0x27767bbc}, {0x8d31b346, 0x668f6a56},
		{0xd38f8f97, 0xf2891498}, {0x9b8d14d3, 0x8f97f288}, {0xd1436ada, 0x93d7e32d}, {0x6bd6d943, 0x2e91d3e3},
		{0xb8c2a5dc, 0x6448379d}, {0x1a1a002, 0xf68402b8}, {0x1bf7faba, 0x21ecdf43}, {0xd540adf4, 0xe06c22a6},
		{0xa28401a2, 0xbaf40001}, {0xac6df542, 0xa4e2d420}, {0x7f8dc449, 0xeb8d6536}, {0x35ddbaa4, 0x48c39c64},
		{0x572b89c, 0x64632698}, {0xfa02b67e, 0x8ed94a9c}, {0xb8609d72, 0x98640726}, {0x9eb548fa, 0x27e8eda},
		{0xb6da7e02, 0x9e8cf94a}, {0x4a7cfab6, 0xda029e8d}, {0x9abb2405, 0x709c6462}, {0x249c06b8, 0x61729867},
		{0x7f66d748, 0xd219957f}, {0xad151a7e, 0xba348506}, {0xd61b4b65, 0x7cd37d96}, {0x827e2903, 0xaf64c731},
		{0x1a367d15, 0x6baac85}, {0x867ead1a, 0x351506b8}, {0x17911d2, 0x7c2dd4a3}, {0x102dd178, 0xa27f01d5},
		{0x3da6ec1b, 0xf1781ced}, {0x68f2a4f6, 0x377820d6}, {0xed7819a4, 0xeff13c1e}, {0xd6a42268, 0xf0f63778},
		{0x73dbf589, 0x74c140f}, {0x20f66aa7, 0x78f0d634}, {0xcf589b, 0xa2788337}, {0x550b433b, 0xaea44c97},
		{0x1bea38ef, 0x79df1e07}, {0x177bfbf3, 0xa4f863d5}, {0x39dcefea, 0x77b1b1e}, {0x3686f34c, 0xe35cae30},
		{0xf8fbf37b, 0xd7a51463}, {0xabc649ca, 0xb3d73461}, {0x60102d64, 0x456fbcc5}, {0x1cef1a39, 0xdfea077b},
		{0x7b5845d0, 0x1f57fb99}, {0xb56fa440, 0x168ab4c3}, {0x4755d35b, 0x981d7bf8}, {0xc3a6b7b5, 0x6c401688},
		{0xa688416c, 0xc017b6b7}, {0xb443b7a6, 0x896cc016}, {0x9847f97b, 0x59d01f57}, {0xf9d17847, 0x575b981f},
		{0x502e246a, 0x7071cc3c}, {0x1f2f3e99, 0x175cac4d}, {0x2470682c, 0x3e7051ce}, {0x4f3cad1f, 0x2e99175c},
		{0x3f5e9b2c, 0x4d151caf}, {0xae991f3f, 0x5f2c4d14}, {0x3e25cc50, 0x2c6a7070}, {0xcc685224, 0x702c3e71},
		{0x50bf8e09, 0x469813ee}, {0x7b5737de, 0x231c7994}, {0xc38ea624, 0xd3dd0f3f}, {0x9734787b, 0x57de231d},
		{0x371fdf55, 0x9620787b}, {0x7bdc7b37, 0x1f559620}, {0xef8c1250, 0xbe09469b}, {0x120a538e, 0x98bfed44},
		{0x42e4ad00, 0x2efd1112}, {0xe51a4b35, 0xb53b40f2}, {0xaefd02e5, 0x102e4110}, {0xf24b42e5, 0x1b35b538},
		{0x493b3518, 0xf1b6e742}, {0x4336e649, 0x3918f1b7}, {0x10ad1242, 0xe5002efd}, {0x110240ae, 0xfee5102d},
		{0xa5f52074, 0xa33e63a2}, {0x6945be55, 0x2bfd774c}, {0x233c75f7, 0xa0a2a661}, {0x4dbd7469, 0x46552bff},
		{0xbffe5547, 0x4d286975}, {0x765469bf, 0xfd474d29}, {0xa12262a5, 0xf474a33f}, {0x6076a523, 0x3df7a0a2},
		{0x7f343428, 0x8b4d30c5}, {0xf5b0ed32, 0x25099861}, {0x374c2b34, 0xc4897d30}, {0x60ed99f5, 0xb1322508},
		{0xed0931b0, 0x6225f598}, {0x9931f4ed, 0x9b06225}, {0xc435317f, 0x34288b4c}, {0x30297c37, 0x4f34c489},
		{0x4502ccf4, 0x4ba0c91d}, {0xf003903c, 0x384c03f}, {0xcfa0f501, 0x1c4944ca}, {0xe744d4b7, 0xfcdba014},
		{0x93843c00, 0x3c03f0c3}, {0xc03ff393, 0x84003c00}, {0x96f8e209, 0xc5c47c95}, {0xe1c60af8, 0x95c5947c},
		{0x60c7c05f, 0xd64fe763}, {0x4438a86c, 0x612c75cd}, {0xc24c5cc7, 0x63d763e7}, {0xcca87544, 0x386c612d},
		{0xa92c6c39, 0xcc614474}, {0x746d44a9, 0x2c39cc60}, {0x93c0775c, 0xc7db1670}, {0xe45f63c2, 0x4cc763d7},
		{0xbcd706bf, 0x2f3580fa}, {0xc27644f, 0x22cfa20c}, {0x736bcd4, 0xfb2ebd83}, {0xf67a00c, 0x244f22ce},
		{0x66cc4c26, 0xf200fa3}, {0xa04c0f66, 0xcc260f23}, {0xf8f5be7c, 0xe92cab34}, {0xbd2e7cf7, 0x34e8f8a9},
		{0xdcdcca60, 0x93962b6f}, {0x9c6977e4, 0xd9cfd3bc}, {0xcb9660df, 0x6c93de28}, {0xbd77d09c, 0x6be4d9cf},
		{0x75cfe46b, 0xbcd89fd1}, {0xd3e49d75, 0xcc6bbcdb}, {0x6cca2bdc, 0xde609397}, {0x2a63dccb, 0x94df6c92},
		{0x39b89439, 0x60fd8285}, {0xac4a5148, 0xbfd51aed}, {0x94fc39ba, 0x85613980}, {0xee5119ac, 0x4948bfd6},
		{0x53d5484a, 0xecbdad1a}, {0x1949ae53, 0xd44aecbd}, {0x84958139, 0xb83960fe}, {0x80393894, 0xfdba8561},
		{0x1542b3f9, 0x1f7add47}, {0xc7b66554, 0x19437966}, {0xb37bf941, 0x451f16de}, {0x66677ac7, 0xb5541941},
		{0x654157b5, 0x641ac77a}, {0x7956c665, 0x43b5641b}, {0x46b2df15, 0x43f91f79}, {0xdffb16b3, 0x7941451e},
		{0x3dd2d093, 0x2fb01ae6}, {0xfdcd851d, 0x6c1ca474}, {0xd3b091d2, 0xe72e3c1a}, {0x7584a4fd, 0xcd1d6c1c},
		{0x841d1dcc, 0x756cfca5}, {0xa51cfd84, 0x1dcc756c}, {0xe6d01a3d, 0xd0932fb2}, {0x18923ed3, 0xb1d2e72c},
		{0x59b2a2fd, 0xb6d9a83c}, {0x246a179e, 0x389c8644}, {0xa2dafdb0, 0x3db459aa}, {0x46148424, 0x6b9e389e},
		{0x149f9c6a, 0x46382486}, {0x879c2614, 0x9c6a4638}, {0x3ea1a859, 0xb2fdb6d8}, {0xaafc5aa2, 0xd9b03db5},
		{0x9bba7bf8, 0xd8c575a7}, {0x4b73802b, 0xea4bed96}, {0xc8fa4e10, 0x167967af}, {0x9783ee4b, 0x702bea49},
		{0x82482b71, 0x97ea4bef}, {0xec2a4b82, 0x4b7197eb}, {0x250a07b1, 0xf26d4e8e}, {0x66fb10a, 0x8df2254e},
		{0xbfcb4f11, 0x9d13dab7}, {0xaadc2761, 0xf482aacc}, {0xd53c7626, 0x5bb0c9a7}, {0xcc26a8aa, 0xdf61f482},
		{0x248362de, 0xcdf4aaa8}, {0xab60a824, 0x82decdf6}, {0xa92fc019, 0x314d7d10}, {0xe5ca0db0, 0xb96aef47},
		{0x2076558c, 0x156a2b16}, {0xbbaf2846, 0xda41b9a8}, {0x55698c77, 0x1416222a}, {0xe1625356, 0x3b36f133},
		{0x41de7f31, 0x2d449faf}, {0x53375561, 0x323be2f2}, {0x16562a20, 0x758c156b}, {0x298e2255, 0x68771416},
		{0xbe5712e0, 0x1f34ae87}, {0x795e0157, 0x42891eed}, {0x1336e256, 0x841fbcaf}, {0xee011d79, 0x5d57428a},
		{0x289555e, 0xef41791e}, {0x1d557a02, 0x895eef41}, {0x8710afbe, 0x56e01f36}, {0xaee3bf13, 0x3656841c},
		{0x4ad42c48, 0x9a5e8c62}, {0x785b0288, 0x407f4318}, {0x3c9d87b3, 0x4b98eff}, {0x65e36d97, 0x2decda51},
		{0x7e885b, 0x18407b43}, {0x42887b00, 0x7c5b1843}, {0xb5df2466, 0x13ec246e}, {0x89a1947, 0xc3c024c9},
		{0x4e461401, 0x7785a7b4}, {0xb5bcf2a6, 0x64637d83}, {0xefb99701, 0xf388286f}, {0x6eeefed8, 0x43d854f2},
		{0x3d9546c2, 0xfc65c9f8}, {0x3ffaa989, 0x3f530b30}, {0x7c195647, 0xb4f14e56}, {0x228edc37, 0x85269362},
		{0x6e8787ca, 0x3f55594d}, {0xc849a23f, 0xda56356f}, {0xb1014e9a, 0xf06a7fb8}, {0xf5daea92, 0xb9dfc5b7},
		{0xeb9b8cf8, 0xcde59d1d}, {0xb0b15b82, 0x572849cd}, {0xb2ad8912, 0x3a706c4a}, {0xe3d6b5f9, 0x4b9cee06},
	},
	{
		{0x7491c76e, 0x9bbd73f1}, {0xa4c17b2f, 0x77003f6e}, {0x3d3aa81c, 0xf2fb534d}, {0xf1dd6e94, 0x87717bb3},
		{0x5abb5cfd, 0x280d32f3}, {0x6e949ba7, 0x73f1d17d}, {0x5cfd32e8, 0x135aad3b}, {0xfb4d3d3a, 0xbcf34812},
		{0xbbe673fd, 0xd01f142f}, {0xe22288ab, 0x469c294c}, {0x39b389e, 0x2e610b36}, {0x2b422688, 0xa9428cfc},
		{0x3b211e23, 0x98960e6b}, {0x1ddbf013, 0xf4266fbf}, {0x1e238e78, 0x8b3b3601}, {0x6116039b, 0x3e2b388e},
		{0x3dcd1ec8, 0xd3e0ebfa}, {0x6bb37b42, 0xaae71671}, {0x603cdf0c, 0x9df05acb}, {0xed00e8dd, 0xdeda33eb},
		{0x7e52d0a9, 0x73e03fd2}, {0xf3e3f8c6, 0x4590c1d0}, {0x4c803dff, 0x1adccb70}, {0x125b1b1, 0x5353b5af},
		{0xb6f820dc, 0x9e6ea505}, {0x9c42c270, 0x3214db6d}, {0xbbb0857, 0xd24a6d8e}, {0x182ebc96, 0xe0c5be65},
		{0x9b0a77cb, 0xa84e124d}, {0xbc96fe60, 0xc51825ae}, {0x77cbb248, 0x4d9b0e0a}, {0x4a6e0bbb, 0x17cd8852},
		{0xf928ecf, 0x8bef0948}, {0xef080f92, 0x8f894ecb}, {0xe4b486bf, 0xa51fafb2}, {0x528f0f8f, 0x8ec80be9},
		{0xb49fbfa4, 0xa6b2e50f}, {0xf8f8bee, 0xc952880f}, {0xbfa4a506, 0xafb492ff}, {0x1fb2e4b4, 0x9fafa6a5},
		{0x745c64df, 0x88bca69c}, {0x33347b52, 0xb4698d9a}, {0x5badfdf1, 0x33cb25ac}, {0x9c7cbf94, 0x44dc68a6},
		{0x19748e9f, 0x1b5eb6ca}, {0xbf9448a4, 0xc69c7c7c}, {0x313bb3dd, 0xe5adec4b}, {0xd49ebf19, 0x6e8a1b56},
		{0x17b42015, 0xc00d0d00}, {0xa7036115, 0x36aa056f}, {0xe32241bc, 0xedc6152e}, {0x152716a1, 0x5636faa},
		{0x22461ce3, 0x21aeedd5}, {0x15d7a000, 0xd14200d}, {0xd10f66fa, 0x18dfbfd5}, {0x4f5c6b29, 0xb3fc6e22},
		{0xf476ca54, 0xe7d015b3}, {0xd013f476, 0xd4f5aa47}, {0xe3231934, 0xc02b95c4}, {0xb6d014f4, 0x6a53e7d5},
		{0xc30b94c3, 0x3924e035}, {0x14f467ca, 0x55b6d3f0}, {0x94c32039, 0x35c304eb}, {0x2b84e323, 0x14d5d920},
		{0xf5d1a428, 0x3568a8d3}, {0x1d7b2639, 0x8c13f148}, {0x4690ccab, 0xfbfb36ba}, {0xd1a8a835, 0xc433f568},
		{0xc513f80e, 0xa8816e8b}, {0xa835d564, 0x28d1b3e8}, {0x2be69bec, 0xb6b0da5b}, {0x93e16ea5, 0x180bc88e},
		{0xb1bbc106, 0xb3479527}, {0x4787b1bb, 0xc6b52113}, {0xdf8bc0e7, 0x69ed3760}, {0x3bc786b1, 0xa107b355},
		{0xdd752264, 0xbaa85a19}, {0x483a60a0, 0x7b9edfac}, {0x277f89e0, 0xf76bc0cd}, {0xdd13c419, 0xb8067ac4},
		{0x9d27c31e, 0xa8bbdfdf}, {0x671ae571, 0x81b4379a}, {0x7bcef8f0, 0x38df51c7}, {0x559eb9a3, 0xd5e324e},
		{0xceff503b, 0xd8e778d1}, {0xdebd28a3, 0x1fc7df9b}, {0x503bd8d8, 0xf1cee77f}, {0x222b7de6, 0x2b00816b},
		{0xb455a6, 0x1dab7d22}, {0xab6200b4, 0x461d35bd}, {0x80fabfdc, 0xcbdac22e}, {0x344b6600, 0xb5a21dbd},
		{0x3abadcc0, 0xffce8bc2}, {0x6600bdb5, 0xbd34420b}, {0xdcc0ebdf, 0xc23aae9a}, {0xdace80fa, 0xbcc23fcb},
		{0xc8bae562, 0x68f979f4}, {0xf974c8ba, 0xe279e568}, {0x53838e61, 0xe2817123}, {0xfaf96268, 0xa574c8f9},
		{0x238161f3, 0x8e634291}, {0x6268a8e5, 0x79faf4d9}, {0x61f3828e, 0x71238341}, {0x81635383, 0x81f12e62},
		{0xf118e3cc, 0xa3dab9be}, {0xdabef118, 0xecb9a3c3}, {0x4a34c09f, 0x7285fc70}, {0xb8faacb1, 0x3dee3d9},
		{0x74c5ff6a, 0x2090529c}, {0xacb103c3, 0xd9b8fefa}, {0x269ee879, 0xfe1c7531}, {0x85f04a34, 0xdf7c6092},
		{0xada9da07, 0x9728d259}, {0x28d9ada9, 0xc7925a17}, {0x177e888, 0x92172568}, {0x49c8c78d, 0xba19b732},
		{0x77f72881, 0x68881205}, {0xc78db73a, 0x1249d9a8}, {0x28817208, 0x8577e817}, {0x17280177, 0xe8856892},
		{0xa95febba, 0x634a2df2}, {0x4a32a95f, 0xfa6deba3}, {0xa519f31d, 0x152fa903}, {0xffea3a69, 0x4bb2a34d},
		{0x19efbd05, 0x1303b529}, {0x3a69434b, 0xadfff2aa}, {0xbd051533, 0x919e3af}, {0x2fa3a519, 0xfd091315},
		{0x91284cc3, 0xfad8769}, {0xad899128, 0x43076ccf}, {0x445a6986, 0x2bf9a1a1}, {0x684d8311, 0x2cc98fa7},
		{0xba79a624, 0x49814be1}, {0x83112fac, 0xc768498d}, {0xa6244be9, 0x81ba6159}, {0xf9a1445a, 0x6621a98b},
		{0xe01c2601, 0xff801c81}, {0xbfe6dd00, 0xa73a26a5}, {0xa25d0648, 0xea281667}, {0x9c2001e0, 0x601ff9c},
		{0xc4ae2ca3, 0xe70e3057}, {0x1e01f86, 0x1c9c21e0}, {0x8e24a26, 0x567d07a8}, {0x4e2e23e4, 0xacb7c710},
		{0x630963ae, 0x6a21c543}, {0x21c36309, 0x6e6543aa}, {0xfeb27f3b, 0x1b063e02}, {0x4961ce63, 0x3a36a25},
		{0x12663b1e, 0xbf22fb1e}, {0xce630a23, 0xa5496361}, {0x3b1ebb1f, 0x3e1262e6}, {0xe63ed8b3, 0x849e03ba},
		{0x79167d10, 0x60613b22}, {0x61227916, 0x707b3d00}, {0xf979ac07, 0xd5e6b835}, {0x36613079, 0x1d02607b},
		{0xb9a747c5, 0x4de973e7}, {0x3079007d, 0x1b366261}, {0xa7d975ec, 0x1839b5e6}, {0xe7496559, 0xa7c7adf3},
		{0x26ce7e9d, 0xe4e34bbf}, {0xe35f26ce, 0x7debbe84}, {0x49cb15b, 0x7ee6e653}, {0xae635de6, 0xde9f24eb},
		{0x5ca6fb64, 0x91531ee6}, {0x5de6c4fe, 0x8bae7f23}, {0xfb649ef1, 0x465cb306}, {0xe6f3049c, 0xbb66515e},
		{0x45fea8d7, 0x6d62528a}, {0x624a45fe, 0xb77288cd}, {0xcb07ec14, 0x29cdc4a1}, {0x9ea25765, 0xe8ca4d72},
		{0xa7edd42b, 0xc01c9c4}, {0x5765ed68, 0xd29eaa42}, {0xd42b09cc, 0x4a7e1cd}, {0xcdc1cb07, 0xf424ac09},
		{0xa0ca1bcb, 0x363db32a}, {0x3daaa0ca, 0xb333bd6}, {0xc8fbd6ea, 0x38aa159f}, {0x2a1dab20, 0xdbcab633},
		{0x9bca0a28, 0xf6ffd8b5}, {0xab20d63b, 0xd32a0abd}, {0xa28f8b6, 0xf59bdfca}, {0xaa1fc8fb, 0xca3596f8},
		{0xeb60e523, 0xa7ee6c28}, {0xee68eb60, 0xe3ac2527}, {0x997d80d7, 0x31ee9684}, {0x20ee63ab, 0x6528e7ec},
		{0x9d8e9739, 0x60c491f6}, {0x63ab67e5, 0x2c20e8ee}, {0x973971e0, 0xd69d848e}, {0xee84997d, 0x973680d1},
		{0xf1c4e432, 0x212350bc}, {0x235cf1c4, 0xf230a421}, {0xedb6cd41, 0xe2cd9517}, {0xa4e35231, 0xc43ce130},
		{0x16cd81ed, 0xad57e2d5}, {0x5231c124, 0x30a4fce3}, {0x81eda2cd, 0x5516d7ed}, {0xcd97edb6, 0xc1f50d42},
		{0x5f525f6c, 0xb25b9c01}, {0x5b815f52, 0x4cbc1f72}, {0xc6c62bad, 0x3cddd3df}, {0x125b8cbf, 0x5f61525c},
		{0x546f912a, 0x70337d88}, {0x8cbf525f, 0x7c12415b}, {0x80b3cb3d, 0x7e47d270}, {0x8f936a74, 0x7128503d},
		{0xfa41556, 0x6556e13b}, {0x56fb0fa4, 0x16613545}, {0x8ce89ed5, 0xbdfe5a78}, {0x2416f66f, 0xb55b0541},
		{0x85cb577a, 0x3f2e506d}, {0xf66fa555, 0x41241b16}, {0x32dd864d, 0x3ea9e3b1}, {0xc98a6be8, 0x85497e00},
		{0x36d20dcd, 0x45dd7942}, {0xb1d9b789, 0x9f0b129a}, {0x60ab5158, 0xb103b2ac}, {0x991df17, 0x9299baab},
		{0xab43b8a0, 0xb14c7112}, {0x896a24fd, 0x7a0ef3f9}, {0xb8a0b111, 0x52ab4c63}, {0x3ac60ab, 0x58b2b151},
		{0xba1448f7, 0x6bcaf00a}, {0xcaeaba14, 0x577008eb}, {0xf9a574, 0x3df2b897}, {0x144af77a, 0x8eaabd0},
		{0x99b2b420, 0xe5771df8}, {0xf77a0bc8, 0xf0144aaa}, {0xb420fde5, 0x7899b712}, {0xf2b700f9, 0xb438857d},
		{0x4203fa18, 0xc3c2d814}, {0xb96f66d2, 0x8b2f1b6c}, {0x44d2f463, 0x1256a162}, {0x3e2d8c2, 0x1a1443d8},
		{0x3e1e0126, 0x4844d0ca}, {0xd8c203da, 0x1803f442}, {0x9825cc77, 0xf9e4ec3d}, {0x309f6123, 0x75aef923},
		{0x33231bec, 0x1dade795}, {0xc21ec2a7, 0x937777f6}, {0xbbc2d3d, 0xa27230a0}, {0x49fa9859, 0x81ffd54c},
		{0xbc29349b, 0x111476e1}, {0x17e32e4f, 0xc1ecaa36}, {0xf9c4143, 0x7f7dccb8}, {0x3da78a72, 0xb3e0cab2},
		{0xfed2b1ab, 0x7e424d11}, {0x95cefe2d, 0xbfaed754}, {0x51faaaca, 0x6b743c3e}, {0x12b9424e, 0x6d858adc},
		{0xca5ce770, 0x371eb5af}, {0xc66f2ce8, 0xef5cdc67}, {0xd78353fd, 0xc5880a74}, {0x91d38362, 0x55956c48},
	},
}

// thlThirdProfiles are thirdHead's per-selector parameters. keyPerm
// is [4,5,6,7,0,1,2,3] for every selector.
var thlThirdProfiles = map[uint32]thlThirdProfile{
	1:  {scalar: 0xefb07a12, inPerm: [8]int{1, 5, 0, 3, 7, 2, 4, 6}, lenXorIdx: 4},
	4:  {scalar: 0x9cca31f4, inPerm: [8]int{5, 0, 7, 6, 2, 3, 1, 4}, lenXorIdx: 2},
	7:  {scalar: 0xac5e15f7, inPerm: [8]int{1, 5, 0, 6, 2, 7, 3, 4}, lenXorIdx: 5},
	10: {scalar: 0xb3d768a8, inPerm: [8]int{3, 1, 7, 4, 5, 6, 2, 0}, lenXorIdx: 2},
	13: {scalar: 0x946d9b66, inPerm: [8]int{2, 0, 6, 1, 5, 3, 7, 4}, lenXorIdx: 6},
}
