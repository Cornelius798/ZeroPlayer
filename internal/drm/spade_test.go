package drm

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// Live vector: episode 7690261304497458201 of series 7690184933037329432.
const liveSpade = "nLwSxG6JI85zhT//c7AK4HauO+lzrg7TdZwO0XWrP+J0pDypqQ=="

func TestDeriveMatchesLiveEpisode(t *testing.T) {
	key, err := Derive(liveSpade)
	if err != nil {
		t.Fatal(err)
	}
	if key.Hex != "1be760855c48a8c86000eeb8c5bb1010" {
		t.Fatalf("key = %q", key.Hex)
	}
	if key.Version != "1" {
		t.Fatalf("version = %q", key.Version)
	}
}

func TestDeriveRejectsGarbage(t *testing.T) {
	cases := []string{"", "not base64 !!", "AAAA", "MTIzNDU2Nzg5MDEyMzQ1Ng=="}
	for _, c := range cases {
		if _, err := Derive(c); err == nil {
			t.Fatalf("%q accepted", c)
		}
	}
}

// Runtime truth vectors (hongguo-web core_spade.js, hooked from
// libttmplayer.so FUN_001c4550; spade hex -> 32-hex-char content key).
// All five are v1 (tag "11" family); no app_v2/web_v2 vector exists in
// that set, and no v2 material was observed in live playback either
// (2026-12-08: 90 spade_a across 2 dramas, all v1). The v2 branch in
// scramble therefore has no test vector — see docs/OPENHONGGUO.md §3.5.
func TestDeriveMatchesTruthVectors(t *testing.T) {
	truth := [][2]string{
		{"93bc1df253ba1bf7618b19c448b806f64d810afc45b715fe5eb925f26cbf12f541ba098282", "287216bfa89e662a0f748120c305e199"},
		{"a1bc2ff164b91df04dbf00f17dba00f47cbb35c27b922aec67a628eb52972fdc7ea036a7a7", "d742b28967e4e6c92b699f4375add27f"},
		{"9cbc12fb588721cd69b739f977b70be7429c08e074990ec847843dcc738638cf76b33ebcbc", "113fb30d9767d80e3edbb905b052204f"},
		{"a3bc2df760ba2bc27b8b34c04a8907f557be19f249be35c748ba03f64fbc1ff161ba29a2a2", "b5674a8384f25d757585dadf343274d5"},
		{"9cbc12f45aba11f76fb814f444bd15f459b225cb5e8c15dd459a0fd170ac0ad358aa108b8b", "121846f9d5829130ebc0397023feaf8c"},
	}
	for i, tv := range truth {
		raw, err := hex.DecodeString(tv[0])
		if err != nil {
			t.Fatal(err)
		}
		k, err := Derive(base64.StdEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if k.Hex != tv[1] {
			t.Fatalf("vector %d: key = %q, want %q", i, k.Hex, tv[1])
		}
		if k.Version != "1" {
			t.Fatalf("vector %d: version = %q, want \"1\"", i, k.Version)
		}
	}
}
