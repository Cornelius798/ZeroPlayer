package hongguo

import (
	"encoding/hex"
	"testing"
)

// F13 V5 variant 5 golden vectors, from the SDK-captured vectors in
// margbug01/MyDouyin internal/hg/hgsign/testdata/medusa_v5.tsv:
// rows 0 and 4 select variant 5 (verified by computing the variant nibble
// from query SM3 / body MD5 / timestamp), the other rows select 12.
// The expected values below are the full 20-byte field 13 (MD5 head +
// f13V5Tail) that MyDouyin's f13V5 produces for those inputs.
func TestF13V5Variant5Golden(t *testing.T) {
	cases := []struct {
		name  string
		query string
		ts    uint32
		want  string
	}{
		{
			"medusa_v5.tsv row 0",
			"query=abc&aid=8662&device_id=1234567890123456&iid=1234567890123457&version_code=74332&version_name=7.4.3.32&ts=1763460000&_rticket=1763460000138",
			1763460000,
			"66e86b14e3ba46657ad786bec996e068dab751f3",
		},
		{
			"medusa_v5.tsv row 4",
			"query=abc&aid=8662&device_id=1234567890123456&iid=1234567890123457&version_code=74332&version_name=7.4.3.32&ts=1763460002&_rticket=1763460002128",
			1763460002,
			"23dd15bca51fc56e1b9c213b62663e1dd8475400",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			qh := sm3([]byte(c.query))
			var bh [16]byte // no body: zero MD5, as in the vectors
			if got := f13V5Variant(qh, bh[:], c.ts); got != 5 {
				t.Fatalf("variant = %d, want 5", got)
			}
			got := hashF13Profile(qh, bh[:], c.ts, true)
			if hex.EncodeToString(got) != c.want {
				t.Fatalf("field 13 = %x, want %s", got, c.want)
			}
		})
	}
}

// Variant 12 must be byte-identical to what we produced before the
// variant-5 port: same head as the SDK, same sumMD5-based tail we have
// always sent (the tail differs from the SDK's f13V5Tail, but the server
// accepts it live — see f13_v5.go). Row 1 of medusa_v5.tsv selects 12.
func TestF13V5Variant12Unchanged(t *testing.T) {
	query := "aid=8662&device_id=1234567890123456&iid=1234567890123457&version_name=7.4.3.32&device_platform=android&_rticket=1763460000123"
	body, err := hex.DecodeString("7b2264725f7363656e65223a22706c61796572222c226d697865645f766964656f5f69645f6d6170223a7b2231303034223a5b2237343231303532363138383439363637225d7d7d")
	if err != nil {
		t.Fatal(err)
	}
	qh := sm3([]byte(query))
	bh := signingBodyHash(body)
	if got := f13V5Variant(qh, bh[:], 1763460000); got != 12 {
		t.Fatalf("variant = %d, want 12", got)
	}
	got := hashF13Profile(qh, bh[:], 1763460000, true)
	want := "e85f9fcb382203123fe05a5f5240f6fe6c715122"
	if hex.EncodeToString(got) != want {
		t.Fatalf("field 13 = %x, want %s", got, want)
	}
}

func TestF13V5Supported(t *testing.T) {
	// All 16 selectors are implemented since the full-selector merge
	// (f13_full.go, f13_table.go); only out-of-nibble values are not.
	for v := uint32(0); v < 16; v++ {
		if !f13V5Supported(v) {
			t.Fatalf("variant %d should be supported", v)
		}
	}
	for _, v := range []uint32{16, 17, 255} {
		if f13V5Supported(v) {
			t.Fatalf("variant %d should not be supported", v)
		}
	}
}
