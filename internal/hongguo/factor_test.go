package hongguo

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Offline vectors for the factor proof (factor.go), pinned 2026-12-11
// when factor became the second signing path. Two independent sets:
//   - testdata/factor-vectors.json: 48 synthetic vectors (6 selectors ×
//     8 input seeds, time boundaries incl. 0, >2^31, 2^32-1), output
//     pinned by SHA-256.
//   - the 12 exact oracle cases below: 2 inputs × 6 selectors,
//     byte-exact 20-byte outputs.
// Live acceptance (real server, corrupt-proof negative control) is in
// factor_live_test.go and the handbook §2.6.

type factorFixture struct {
	Selector int    `json:"toy_seed"`
	Seed     int    `json:"public_input_seed"`
	Seconds  uint32 `json:"public_seconds"`
	SHA256   string `json:"output_sha256"`
}

func TestFactorVectors48(t *testing.T) {
	raw, err := os.ReadFile("testdata/factor-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []factorFixture
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures) != 48 {
		t.Fatalf("fixture count = %d, want 48", len(fixtures))
	}
	for i, fixture := range fixtures {
		input := make([]byte, 52)
		for j := range input {
			input[j] = byte(j*37 + fixture.Seed)
		}
		got, err := factorProof(input, fixture.Seconds, fixture.Selector)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		sum := sha256.Sum256(got[:])
		if hex.EncodeToString(sum[:]) != fixture.SHA256 {
			t.Errorf("case %d selector=%d seed=%d seconds=%d: sha256=%x want %s (out=%x)",
				i, fixture.Selector, fixture.Seed, fixture.Seconds, sum, fixture.SHA256, got)
		}
	}
}

func TestFactorExactOracleCases12(t *testing.T) {
	cases := []struct {
		inputHex string
		seconds  uint32
		want     [6]string
	}{
		{
			inputHex: "2dac7dffeab8493e99962dd316f86a165df7f16ed2dff743ba217f0e160cab52" +
				"bb6cb5c68df4652941caf652a366f2d8" + "00f15365",
			seconds: 1700000000,
			want: [6]string{
				"c926550e8e60caa463cfbc39a8e913a91a6900ca",
				"52b2ec320048bdefe9359fcb40717a5b02ae2565",
				"57ea1a46930b5b5538d864f7ab0e5976880e7a12",
				"f48531414bc37409fcc3aaf6cbe56bd701cb15da",
				"479eb27e66ecf7d104074180806f701210273593",
				"e36209a977986929d2c93c85a3c305de8957681b",
			},
		},
		{
			inputHex: "73a536508ca6e089d40a0d35a4a9804c57729f53f1be832bcfd0da2516cc789b" +
				"d41d8cd98f00b204e9800998ecf8427e" + "2878e86a",
			seconds: 1793620008,
			want: [6]string{
				"837e15cb0580a19e521239bbaddb62f459684a9f",
				"7f5ac8f8e1bb34d77ac6a09ec04dee52803e179f",
				"a3cc89ccd081dd31592496c1e93c8a51c0b7676c",
				"1f9af53b1ffd7ce94769ee12bb522fab01081312",
				"a0561d4417ab91ac29b530637fba9d9fc8cb83a4",
				"baf29e890ced22cc22a01930cf7b82f9cbe75479",
			},
		},
	}
	for caseIndex, tc := range cases {
		input, err := hex.DecodeString(tc.inputHex)
		if err != nil {
			t.Fatal(err)
		}
		for i, selector := range []int{0, 3, 6, 9, 12, 15} {
			got, err := factorProof(input, tc.seconds, selector)
			if err != nil {
				t.Fatalf("case %d selector %d: %v", caseIndex, selector, err)
			}
			if hex.EncodeToString(got[:]) != tc.want[i] {
				t.Errorf("case %d selector %d: got %x want %s", caseIndex, selector, got, tc.want[i])
			}
		}
	}
}

func TestFactorRejectsInvalidArguments(t *testing.T) {
	if _, err := factorProof(make([]byte, 51), 0, 0); err == nil {
		t.Fatal("51-byte input accepted")
	}
	if _, err := factorProof(make([]byte, 52), 0, 1); err == nil {
		t.Fatal("selector 1 accepted")
	}
	if _, err := factorProof(make([]byte, 52), 0, 16); err == nil {
		t.Fatal("selector 16 accepted")
	}
}

// The factor selector is the same nibble F13 computes: the IV chain
// over the concatenated 52-byte input (global byte parity) equals
// f13RawNibble's segmented chain because every segment length is
// even. Pin that equivalence — the request builder relies on it when
// it searches _rticket with f13RawNibble.
func TestFactorSelectorEqualsF13Nibble(t *testing.T) {
	for seed := 0; seed < 64; seed++ {
		qh := make([]byte, 32)
		bh := make([]byte, 16)
		for i := range qh {
			qh[i] = byte(i*31 + seed*7)
		}
		for i := range bh {
			bh[i] = byte(i*17 + seed*13)
		}
		ts := uint32(1700000000 + seed*99991)
		input := join(qh, bh, le32(ts))
		state := uint32(f13Seed)
		for i, b := range input {
			if i&1 == 0 {
				state = (state >> 4) ^ state ^ (state << 6) ^ uint32(b)
			} else {
				state = ^((state >> 7) ^ state ^ (uint32(b) | (state << 12)))
			}
		}
		if got, want := f13RawNibble(qh, bh, ts), state&15; got != want {
			t.Fatalf("seed %d: f13RawNibble=%d, concatenated selector=%d", seed, got, want)
		}
	}
}

// The factor request builder must land on a selector divisible by 3
// by bumping _rticket, and otherwise match the F13 single-video
// request shape (same endpoint, x-medusa present).
func TestSignedFactorVideoModelRequestShape(t *testing.T) {
	dev := &device{DeviceID: "1234567890123456", IID: "1234567890123457", CDID: "test-cdid"}
	now := time.Unix(1765450000, 123000000)
	req, selector, err := signedFactorVideoModelRequest(context.Background(), "7701937936731737112", dev, now)
	if err != nil {
		t.Fatal(err)
	}
	if selector%3 != 0 {
		t.Fatalf("selector = %d, want divisible by 3", selector)
	}
	if !strings.HasSuffix(req.URL.Path, "/novel/player/video_model/v1/") {
		t.Fatalf("path = %s", req.URL.Path)
	}
	if req.Header.Get("x-medusa") == "" {
		t.Fatal("x-medusa missing")
	}
	ticket, err := strconv.ParseInt(req.URL.Query().Get("_rticket"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if ticket < now.UnixMilli() || ticket >= now.UnixMilli()+1024 {
		t.Fatalf("_rticket = %d, want within search window of %d", ticket, now.UnixMilli())
	}
	// Recompute the selector from the final wire query/body: it must
	// be the selector the builder reported.
	body := []byte(`{"biz_param":{"need_all_video_definition":true,"video_id_type":0,"video_platform":3},"video_id":"7701937936731737112"}`)
	bh := md5.Sum(body)
	qh := sm3([]byte(req.URL.RawQuery))
	if got := int(f13RawNibble(qh, bh[:], uint32(now.Unix()))); got != selector {
		t.Fatalf("wire selector = %d, builder reported %d", got, selector)
	}
}
