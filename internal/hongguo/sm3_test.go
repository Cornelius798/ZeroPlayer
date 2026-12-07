package hongguo

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Standard SM3 vectors (GB/T 32905-2016, section A): the empty string and
// "abc" are the standard's own examples; "abcd" x 16 is the standard's
// 512-bit example. The padding-boundary cases (55/56/64/119/120 bytes of
// 'a') are golden values from an independent implementation (Python
// hashlib SM3), chosen because 55/56 straddle the padding boundary and
// 119/120 straddle the two-block boundary.
func TestSM3StandardVectors(t *testing.T) {
	for _, v := range []struct {
		input []byte
		want  string
	}{
		{[]byte(""), "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"},
		{[]byte("abc"), "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"},
		{bytes.Repeat([]byte("abcd"), 16), "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"},
		{bytes.Repeat([]byte("a"), 55), "288337eef51eec62e7544d7270424c8dbe656254c99852870a73b2453a6a7fb1"},
		{bytes.Repeat([]byte("a"), 56), "ba00ebedaab54065a5fd4f9f56326016203166bcee3eed44ea868d59d67aa3c8"},
		{bytes.Repeat([]byte("a"), 64), "616ec433c359e7c2b19f360e2b8f2a1b6e9ed76b8dc1a7d207b31a5341c611e9"},
		{bytes.Repeat([]byte("a"), 119), "53282a90724e9eb79b18d06b5b8f7f02d046e18b29247dcdb064a136d5c4459a"},
		{bytes.Repeat([]byte("a"), 120), "4c9f0fe9f36ffe0191af73560c4afb1b671be02ba2d0e0c161b1e03488c2a45c"},
	} {
		if got := hex.EncodeToString(sm3(v.input)); got != v.want {
			t.Fatalf("SM3(%d bytes) = %s, want %s", len(v.input), got, v.want)
		}
	}
}

// sm3 must not mutate its input (callers pass slices they keep using).
func TestSM3DoesNotMutateInput(t *testing.T) {
	in := []byte("abc")
	before := append([]byte(nil), in...)
	sm3(in)
	if !bytes.Equal(in, before) {
		t.Fatalf("sm3 mutated its input: %q -> %q", before, in)
	}
}
