// AES-V3 carrier + xmxor — the message-mixing transform and the custom
// cipher that encrypts the packed Medusa message (spec
// ~/workspace/scratch/zeroplayer-signing-spec-20261207.md §6.2).
//
// The carrier is NOT standard AES: a custom 2-round cipher (sbox lookup,
// permutation passes, a MixColumns-style column mix in round 1) with a
// time-dependent key schedule, wrapped in CBC-like chaining with a custom
// IV. The sbox slice, permutation, order, and initial key are all selected
// by ts & 3 — the same message signed at different seconds encrypts
// differently. Legacy and V5 use different sboxes (medusaSbox here,
// mobileSbox in sign_v5.go) and different permutation/order/initial
// values. Output of encrypt is the last key byte || ciphertext.
//
// xmxor is its own primitive — the message-mixing transform applied
// before the carrier — not to be confused with the carrier itself.
//
// SPDX-License-Identifier: Apache-2.0 (derived from the smovie lineage;
// rewritten from the spec §6.2 description).
package hongguo

import (
	"encoding/base64"
	"math/bits"
)

// xmxorMixByte is the per-byte transform of xmxor: rotate-left-4, add the
// key byte, complement-XOR the next key byte, rotate-left-3, add the next
// key byte again, XOR the first key byte, and complement on write.
func xmxorMixByte(b, d0, d1 byte) byte {
	v := bits.RotateLeft8(b, 4) + d0
	v = (^v) ^ d1
	v = bits.RotateLeft8(v, 3)
	v += d1
	v ^= d0
	return ^v
}

// xmxor mixes a Medusa message with a 32-byte hash before the carrier.
// The per-byte transform walks the message backwards into the output,
// then three fix-up passes repair the head, chain the middle, and fold a
// checksum into the first byte. It never mutates its inputs.
func xmxor(data, key []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		at := (i * 4) & 28
		out[len(data)-i-1] = xmxorMixByte(b, key[at], key[at+1])
	}
	n := len(out)
	last := out[n-1] ^ out[n-2]
	first := out[0]
	// Fix-up pass 1: repair the first three bytes from the tail.
	out[0] = ^last + first
	out[1] = (out[0] ^ out[n-1] ^ 254) + out[1]
	out[2] += (last - first) ^ bits.RotateLeft8(out[1], 3) ^ 2
	// Fix-up pass 2: chain every following byte off the two before it.
	for i := 0; i < n-4; i++ {
		temp := bits.RotateLeft8(out[i+2], 3) ^ out[i+1] ^ byte(i+3)
		out[i+3] = ^temp + out[i+3]
	}
	// Fix-up pass 3: fold the tail and a checksum into the head.
	out[n-1] ^= out[n-2]
	var sum byte
	for _, b := range out[1:] {
		sum += b
	}
	out[0] = (out[0] ^ out[1]) + sum
	return out
}

// carrierTables holds the ts & 3-selected parameters of the AES-V3
// carrier: which row of the sbox to use is a slice, but the permutation,
// the byte order, the initial key word, and the two bit shuffles all
// switch on the same selector.
type carrierTables struct {
	permutation [4]int
	order       [16]int
	initial     uint32
	wire        [8]uint
	compact     [8]uint
}

var (
	legacyCarrierTables = [4]carrierTables{
		{permutation: [4]int{1, 0, 2, 3}, order: [16]int{0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3}, initial: 0xca025ddc, wire: [8]uint{5, 6, 2, 4, 3, 1, 0, 7}, compact: [8]uint{1, 6, 0, 7, 2, 4, 5, 3}},
		{permutation: [4]int{2, 0, 3, 1}, order: [16]int{0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11}, initial: 0x823dc546, wire: [8]uint{5, 6, 2, 4, 3, 1, 0, 7}, compact: [8]uint{1, 6, 0, 7, 2, 4, 5, 3}},
		{permutation: [4]int{0, 1, 3, 2}, order: [16]int{0, 9, 14, 7, 4, 13, 2, 11, 8, 1, 6, 3, 12, 5, 10, 15}, initial: 0xc9420583, wire: [8]uint{5, 6, 2, 4, 3, 1, 0, 7}, compact: [8]uint{1, 6, 0, 7, 2, 4, 5, 3}},
		{permutation: [4]int{1, 0, 2, 3}, order: [16]int{0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3}, initial: 0xc298225f, wire: [8]uint{5, 6, 2, 4, 3, 1, 0, 7}, compact: [8]uint{1, 6, 0, 7, 2, 4, 5, 3}},
	}
	v5CarrierTables = [4]carrierTables{
		{permutation: [4]int{2, 0, 3, 1}, order: [16]int{0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11}, initial: 0xbbb5de72, wire: [8]uint{6, 5, 3, 4, 2, 7, 1, 0}, compact: [8]uint{1, 7, 3, 6, 2, 0, 4, 5}},
		{permutation: [4]int{1, 3, 2, 0}, order: [16]int{0, 9, 14, 11, 4, 13, 2, 3, 8, 1, 6, 15, 12, 5, 10, 7}, initial: 0xd4638d5b, wire: [8]uint{6, 5, 3, 4, 2, 7, 1, 0}, compact: [8]uint{1, 7, 3, 6, 2, 0, 4, 5}},
		{permutation: [4]int{3, 2, 1, 0}, order: [16]int{0, 9, 14, 3, 4, 13, 2, 15, 8, 1, 6, 11, 12, 5, 10, 7}, initial: 0x92a5f73b, wire: [8]uint{6, 5, 3, 4, 2, 7, 1, 0}, compact: [8]uint{1, 7, 3, 6, 2, 0, 4, 5}},
		{permutation: [4]int{2, 3, 1, 0}, order: [16]int{0, 9, 14, 15, 4, 13, 2, 3, 8, 1, 6, 11, 12, 5, 10, 7}, initial: 0x89f8a1c9, wire: [8]uint{6, 5, 3, 4, 2, 7, 1, 0}, compact: [8]uint{1, 7, 3, 6, 2, 0, 4, 5}},
	}
)

// aesV3 is one configured AES-V3 carrier: a 256-byte sbox slice, the
// ts-selected tables, and the 48-byte expanded key schedule.
type aesV3 struct {
	box           []byte
	permutation   [4]int
	order         [16]int
	keys          [48]byte
	wire, compact [8]uint
}

// expandCarrierKeys runs the time-dependent key schedule: the first 16
// key bytes are the initial word XOR the signing key, then 8 more words
// are derived, with every fourth word passing through the sbox keyed by
// a byte of the initial word (the shift grows with the round count).
func expandCarrierKeys(initial uint32, key, box []byte) [48]byte {
	var keys [48]byte
	for i := 0; i < 16; i++ {
		keys[i] = le32(initial)[i%4] ^ key[i]
	}
	rounds := 8
	for i := 4; i < 12; i++ {
		at := 4 * (i - 1)
		x, b, c, d := keys[at], keys[at+1], keys[at+2], keys[at+3]
		if i&3 == 0 {
			x, b, c, d = byte(initial>>uint(rounds&24))^box[b], box[c], box[d], box[x]
		}
		rounds += 2
		keys[at+4] = x ^ keys[at-12]
		keys[at+5] = b ^ keys[at-11]
		keys[at+6] = c ^ keys[at-10]
		keys[at+7] = d ^ keys[at-9]
	}
	return keys
}

// newAesV3 builds the legacy (non-V5) carrier.
func newAesV3(key []byte, ts uint32) *aesV3 {
	return newSigningCarrier(key, ts, false)
}

// newSigningCarrier builds a carrier for the given signing key and
// timestamp. The sbox slice, permutation, order, and initial key are all
// selected by ts & 3; V5 additionally switches to the profile sbox and
// its own tables.
func newSigningCarrier(key []byte, ts uint32, v5 bool) *aesV3 {
	n := ts & 3
	tables := legacyCarrierTables[n]
	box := medusaSbox[n*256 : (n+1)*256]
	if v5 {
		tables = v5CarrierTables[n]
		box = activeProfile().sbox[n*256 : (n+1)*256]
	}
	return &aesV3{
		box:         box,
		permutation: tables.permutation,
		order:       tables.order,
		keys:        expandCarrierKeys(tables.initial, key, box),
		wire:        tables.wire,
		compact:     tables.compact,
	}
}

// addRoundKey XORs one round of the key schedule into the state; the key
// byte for column j comes from the permutation-selected slot.
func (a *aesV3) addRoundKey(rows *[4][4]byte, round int) {
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			rows[i][j] ^= a.keys[round*16+i*4+a.permutation[j]]
		}
	}
}

// mixColumn is the round-1 column mix: the AES-style xtime step (x<<1,
// XOR 0x1b on overflow) folded across each column of the state.
func mixColumn(rows *[4][4]byte) {
	xt := func(x byte) byte {
		if x&128 != 0 {
			return x<<1 ^ 0x1b
		}
		return x << 1
	}
	for i := 0; i < 4; i++ {
		t := rows[0][i] ^ rows[1][i] ^ rows[2][i] ^ rows[3][i]
		u := rows[0][i]
		rows[0][i] ^= t ^ xt(rows[0][i]^rows[1][i])
		rows[1][i] ^= t ^ xt(rows[1][i]^rows[2][i])
		rows[2][i] ^= t ^ xt(rows[2][i]^rows[3][i])
		rows[3][i] ^= t ^ xt(rows[3][i]^u)
	}
}

// block encrypts one 16-byte block: two rounds of sbox lookup (with the
// permutation selecting the source row), an order shuffle, and — in
// round 1 only — a second permutation pass plus the column mix. The
// output is the state XOR the final 16 key bytes.
func (a *aesV3) block(value []byte) []byte {
	var rows [4][4]byte
	for i := range rows {
		copy(rows[i][:], value[i*4:])
	}
	a.addRoundKey(&rows, 0)
	for round := 1; round < 3; round++ {
		old := rows
		for i := 0; i < 4; i++ {
			for j := 0; j < 4; j++ {
				rows[i][j] = a.box[old[a.permutation[i]][j]]
			}
		}
		old = rows
		for i, at := range a.order {
			rows[i/4][i%4] = old[at/4][at%4]
		}
		if round == 1 {
			old = rows
			for i := 0; i < 4; i++ {
				for j := 0; j < 4; j++ {
					rows[i][j] = old[i][a.permutation[j]]
				}
			}
			mixColumn(&rows)
		}
		a.addRoundKey(&rows, round)
	}
	var out []byte
	for i := range rows {
		for j := range rows[i] {
			out = append(out, rows[i][j]^a.keys[16+i*4+j])
		}
	}
	return out
}

// encrypt runs the carrier over a packed message: the first 248 source
// bits are repacked through the wire/compact bit shuffles (bit 248 is a
// padding marker), the result is encrypted in CBC-like chaining with
// the given IV, and the keystream bits are written back into the
// source. The returned bytes are the last byte of the generated
// keystream followed by the ciphertext.
//
// The repack walks bit planes: plane 0 is the wire/compact mapping;
// plane p takes bit (wire[j]+p)%8 of source byte j for output bit
// compact[j]. Messages of 248 bytes or more are sealed by plane 0
// alone, exactly as before. Shorter messages continue into planes
// 1..7, so they seal instead of panicking on source[0:248] —
// previously a packed message under 248 bytes crashed here. (THL's
// short-message seal follows the same rule; its 8-plane table is
// reproduced exactly by this formula for the V5 tables.)
func (a *aesV3) encrypt(source, iv []byte) []byte {
	// invCompact[d] is the source byte whose compact value is d.
	var invCompact [8]uint
	for j, c := range a.compact {
		invCompact[c] = uint(j)
	}
	// Extract 31 bytes through the planes, in plane order. A message
	// under 32 bytes cannot fill all 31 bytes; the remainder of plain
	// stays zero (only plain[31]=1 is set below), and embed stops when
	// the planes run out — the function stays total either way.
	var plain [32]byte
	words := len(source) / 8
	n := 0
	for p := 0; p < 8 && n < 31; p++ {
		for w := 0; w < words && n < 31; w++ {
			var v byte
			for d := 0; d < 8; d++ {
				j := invCompact[d]
				v |= ((source[w*8+int(j)] >> ((a.wire[j] + uint(p)) & 7)) & 1) << uint(d)
			}
			plain[n] = v
			n++
		}
	}
	plain[31] = 1
	var key []byte
	previous := iv
	for i := 0; i < 32; i += 16 {
		block := append([]byte(nil), plain[i:i+16]...)
		for j := range block {
			block[j] ^= previous[j]
		}
		previous = a.block(block)
		key = append(key, previous...)
	}
	out := append([]byte(nil), source...)
	n = 0
	for p := 0; p < 8 && n < 31; p++ {
		for w := 0; w < words && n < 31; w++ {
			for d := 0; d < 8; d++ {
				j := invCompact[d]
				at := w*8 + int(j)
				bit := (a.wire[j] + uint(p)) & 7
				out[at] = out[at] & ^(byte(1)<<bit) | ((key[n]>>uint(d))&1)<<bit
			}
			n++
		}
	}
	return append([]byte{key[len(key)-1]}, out...)
}

// medusaSbox is the legacy carrier's 1024-byte sbox (four 256-byte
// slices, selected by ts & 3), base64-encoded.
var medusaSbox, _ = base64.StdEncoding.DecodeString("+n0Ia5xZs0sEXznQOEqRmQBnpiCf9U2Ccybu3xhmgzOAAxn72f6uqqmwUsYL83klTni0NqxdGieeiNu9PGPsSRXBMB/cuFbUbM3KCUPINaPvHvSW0vwOcnuUhNHqRVpiAj/TEoE0K91+5ijypUYTATsh9mE3KSoN7Yyvv51cuyR2D3XkU4nhmI2xmmVwT1RMWKtub4sjxAcRDLrPoKSO2AU9FLLadMPX577Wf95IFj6FkKFVt3dCIsmGUC4X+WQxLJvxbRxEaOPpqJOXyzJX6+Vxaq3AzMfF/WAdoi1Hp+JRaV56zgpBtpWP97mH4DoGEIq1+FvV8LyS/3wvwugbQOwb2r26mJEMsiuDQTRn+wrYdrVGBVlhI3WQhyrjUBVMrLF5667llUcEaPCGPVGLD8qO5LlO8hKCvA7V9+8oJc9bXelqVQLhM76T5/WtnT45JKji+hdX0HoNCDDWuKON/QeaxB5uImSX0h2wv0VmP2zd2yeApxHcpsVS+MC2yFwAc2B7oBkTqsk1SEvTpM2fmfMQREBUfin0Bh+iq6EvPPavhWI2IX9e3yAas7Tm/3KEj2UmlFp36kN4x0rMLBRrxuh0U/zUHM4xcAMYjJY4MonxOl/X+alpt2M3WMI7w3HLnpIBigtNiJu7T21v4P6lSd5WFgntnMEt7oF92XzRLkJbTcGmXepE/UVOG6E/0YnhfS+q26utWcuxzpooyeD2cDlK1/8w9d28VzsRjbLuALbmGlp8+d7EzS6Au7lMpZ+ECMZvQmzwJ+eLOpxR+2chdUExp8ogQyq3v9l68rX4jCwjg0+PYKAEEzcU4wHFY2ZcdIHfWL1okD3SszT0GZMyKdZJrg1L2AeerB4tC0C4crp2EHGo5FYdSP7lwkeR2ocmnR+Ia8CYviUJlzOjhRZef9xuVOn3qcjow3fQgivsAmKKkg4+sA8F8/GWeDiGNhg8JM8KtFPMYWWkx5TVFX5t73kiNRJqjlIGVXtGZFCV4gzt0xcDopuZ6xz8r9Rzafpf9ywev8jh8592gHFIqpStZPuJxmDDMrNN0uBE3V+oscdoIzTJbRJ/t+sVvqnReJOgDJKk10fjisJwqyZBmnmn2BSFj8BvVtCMEbkuPOKdzw7eA11GPs04Qw8zWtkaZWwiO/wwpojqN6K0jY5RnNZA7vn4hPSul+nKCkVnVwQvg1zVxcSCtqORmB9KrJaBbssbCQivGJVJfVTt+hYxOtq4ZvWl8f4QAQZ0zGPffCgl9s6yT4vlvIdpu4YhBwA25wtQWZsc6GJYGWHyvSdeuh3mmUI9DSq13Fsp8C1MU3tqc04/df9LoTUXVXI5INOw/e8C7Hd+5CvbkMEFnnrUUmskEw==")
