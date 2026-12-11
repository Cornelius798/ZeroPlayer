package hongguo

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// F13 V5 full 16-selector vectors, generated 2026-12-11 by running the
// official libmetasec_ml.so VM bytecode in a local offline oracle
// harness. Three independent sets (golden / fresh / boundary), 128
// vectors each, 8 per selector, fixed inputs. Production output must
// match the oracle head for every selector; the tail must match the
// SDK tail for every selector except 12, which deliberately keeps its
// long-standing signingChecksum-based tail (server-accepted live, see
// f13_v5.go) — that divergence is pinned here, not smoothed over.

type f13FullVector struct {
	Selector uint32 `json:"selector"`
	QuerySM3 string `json:"query_sm3_hex"`
	BodyMD5  string `json:"body_md5_hex"`
	Khronos  uint32 `json:"khronos"`
	Head     string `json:"head_hex"`
	TailSDK  string `json:"tail_sdk_hex"`
}

func checkF13FullVectors(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vecs []f13FullVector
	if err := json.Unmarshal(data, &vecs); err != nil {
		t.Fatal(err)
	}
	if len(vecs) != 128 {
		t.Fatalf("%s: %d vectors, want 128", path, len(vecs))
	}
	pass := map[uint32]int{}
	for _, v := range vecs {
		qh, err := hex.DecodeString(v.QuerySM3)
		if err != nil {
			t.Fatal(err)
		}
		bh, err := hex.DecodeString(v.BodyMD5)
		if err != nil {
			t.Fatal(err)
		}
		if got := f13RawNibble(qh, bh, v.Khronos); got != v.Selector {
			t.Errorf("selector mismatch: got %d want %d", got, v.Selector)
			continue
		}
		out := hashF13Profile(qh, bh, v.Khronos, true)
		if len(out) != 20 {
			t.Errorf("sel %d: %d bytes, want 20", v.Selector, len(out))
			continue
		}
		if hex.EncodeToString(out[:16]) != v.Head {
			t.Errorf("sel %d head mismatch: got %x want %s", v.Selector, out[:16], v.Head)
			continue
		}
		if v.Selector == 12 {
			// Production tail for 12 is signingChecksum|0x20, not the
			// SDK tail; pin both facts.
			wantTail := le32(signingChecksum(out[:16]) | 0x20)
			if hex.EncodeToString(out[16:]) != hex.EncodeToString(wantTail) {
				t.Errorf("sel 12 tail: got %x want production tail %x", out[16:], wantTail)
				continue
			}
			if hex.EncodeToString(out[16:]) == v.TailSDK {
				t.Errorf("sel 12 tail unexpectedly equals SDK tail %s; tail decision changed?", v.TailSDK)
				continue
			}
		} else if hex.EncodeToString(out[16:]) != v.TailSDK {
			t.Errorf("sel %d tail mismatch: got %x want SDK tail %s", v.Selector, out[16:], v.TailSDK)
			continue
		}
		pass[v.Selector]++
	}
	for sel := uint32(0); sel < 16; sel++ {
		if pass[sel] != 8 {
			t.Errorf("sel %d: %d/8 passed", sel, pass[sel])
		}
	}
}

func TestF13FullGoldenVectors(t *testing.T) {
	checkF13FullVectors(t, "testdata/f13-full-golden.json")
}

func TestF13FullFreshVectors(t *testing.T) {
	checkF13FullVectors(t, "testdata/f13-full-fresh.json")
}

func TestF13FullBoundaryVectors(t *testing.T) {
	checkF13FullVectors(t, "testdata/f13-full-boundary.json")
}
