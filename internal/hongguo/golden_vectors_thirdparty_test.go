// Third-party cross-validation vectors (2026-12-08).
//
// Sources (all test data, no code copied in):
//   - hongguo-web `selftest.js` §11 (hashF13 three branches) and §23
//     (Ladon, Argus digests, Simon, Argus ciphertext x3), MIT.
//     The repo's copy of that evidence lives at
//     ~/workspace/scratch/hongguo-github-sweep-20261208/deep/hgweb/.
//   - zfdang/hongguo-open-player test fixtures
//     `test/fixtures/v5/signing-v5-f13.json` (32 entries) and
//     `test/fixtures/v5/signing-v5-carrier.json` (4 entries), GPL-3.0-only,
//     copied verbatim into testdata/thirdparty-f13-v5.json and
//     testdata/thirdparty-carrier-v5.json.
//   - THL portable signer (never88gone/THLRedGuo, GPL-3.0-only) used as a
//     black-box oracle: the medusa prefix and helios values below were
//     produced by running it in Node on fixed inputs and replaying the
//     random it embedded in its own output through our functions.
//     No THL code is in this repo.
//
// What is NOT covered here, and why:
//   - hashF13 branch 2 (selftest §11, ts=1793620008): hongguo-web's
//     branch2F13 (N3urda lineage, IV-derived rotations, BRANCH2 tables) is
//     a different function from the SDK's variant 5 that our V5 path uses
//     for raw nibble 5 (ts-derived rotations, SDK K table, f13_v5.go).
//     Both select on the same nibble, but they compute different digests.
//     Our variant 5 is the one the server accepts: it matches the
//     SDK-captured vectors in f13_v5_test.go (MyDouyin medusa_v5.tsv rows
//     0 and 4) and live V5 playback, which routinely selects nibble-5
//     tickets. Do not add the branch-2 expected value as a test for our
//     code — it would fail by design, not by bug. See REPORT.md
//     ~/workspace/scratch/hongguo-vectors-diff-20261208/REPORT.md.
//   - Ladon: the hongguo-web Ladon vector (ts=1700000000, aid 1967,
//     random 01020304 -> AQIDBKM7Y7bWnOIUXmTybD6/MpGbuge4sBwUJsyHVivhtMsH)
//     is byte-identical to testdata/playback-551.json entries 0 and 2,
//     already covered by TestPlayback551Vectors. No duplicate test here.
//   - Argus ciphertext with installId='': hongguo-web's callers pass an
//     empty installId, so their published vectors have Argus field 16
//     empty. Our playbackArgus puts the query's iid in field 16
//     (argusBean), and the server accepts that live. The vectors below
//     are the same three inputs with installId set to the query's iid
//     (produced by running hongguo-web's Argus.sign that way), which is
//     what our code emits. The empty-field-16 form is not what we send;
//     do not "fix" field 16 to empty.
//
// All tests here are offline and deterministic: fixed inputs, fixed
// randoms, no network, no clock.
package hongguo

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// hashF13 branch 0 (hongguo-web selftest §11, ts=1793620001, nibble 15):
// the legacy branch-0 path reproduces the expected 20 bytes exactly.
func TestThirdPartyHashF13Branch0(t *testing.T) {
	qh := sm3([]byte("aid=8662&device_id=700000000000000&ts=1793620001"))
	bh := md5.Sum([]byte(`{"a":1}`))
	got := hashF13Profile(qh, bh[:], 1793620001, false)
	if hex.EncodeToString(got) != "9453f32d76ec1dc1df9e872f5d57f1957e141939" {
		t.Fatalf("branch-0 F13 = %x", got)
	}
}

// hashF13 branch 1 (hongguo-web selftest §11, ts=1793620000, nibble 4):
// branch 1 returns 36 bytes, querySm3[:16] || bodyMd5 || le32(checksum).
// Our signer never emits branch 1 — it retries _rticket until the branch
// is 0 (legacy) or the nibble is 5/12 (V5) — but the composition is pinned
// here so a regression in sm3/md5/signingChecksum is caught, and so the
// next maintainer can see branch 1 is understood, not missing.
func TestThirdPartyHashF13Branch1Composition(t *testing.T) {
	qh := sm3([]byte("aid=8662&device_id=700000000000000&ts=1793620000"))
	bh := md5.Sum([]byte(`{"a":1}`))
	got := append(append(append([]byte{}, qh[:16]...), bh[:]...),
		le32(signingChecksum(append(append([]byte{}, qh...), bh[:]...)))...)
	if hex.EncodeToString(got) != "b93e5ea3f34b2ed5f8ebfecbe8968697bb6cb5c68df4652941caf652a366f2d875118e1b" {
		t.Fatalf("branch-1 composition = %x", got)
	}
}

// Argus digests (hongguo-web selftest §23): bodyHash('') is SM3 of 16 zero
// bytes [:6]; queryHash is SM3 of the raw query [:6]; a body stub hashes
// via MD5 first (the stub is the MD5 hex of body '{"x":1}').
func TestThirdPartyArgusDigests(t *testing.T) {
	if got := hex.EncodeToString(sm3(make([]byte, 16))[:6]); got != "106e34a2b8c7" {
		t.Fatalf("bodyHash('') = %s", got)
	}
	if got := hex.EncodeToString(sm3([]byte("aid=1967&device_id=123"))[:6]); got != "925b8d86b20f" {
		t.Fatalf("queryHash = %s", got)
	}
	stub := md5.Sum([]byte(`{"x":1}`))
	if hex.EncodeToString(stub[:]) != "ac3ef48caa08fa3ed5e025da69edc645" {
		t.Fatalf("md5 stub = %x", stub)
	}
	if got := hex.EncodeToString(sm3(stub[:])[:6]); got != "5048b6e949d0" {
		t.Fatalf("bodyHash(stub) = %s", got)
	}
}

// Simon 64/128 group (hongguo-web selftest §23): key words and plaintext
// are little-endian u64s, matching argus551.go's layout.
func TestThirdPartySimon(t *testing.T) {
	var keyBytes [32]byte
	for i, w := range []uint64{1111111111111111111, 2222222222222222222, 3333333333333333333, 4444444444444444444} {
		binary.LittleEndian.PutUint64(keyBytes[i*8:], w)
	}
	var block [16]byte
	binary.LittleEndian.PutUint64(block[0:], 1234567890123456789)
	binary.LittleEndian.PutUint64(block[8:], 9876543210987654321)
	rk := simon64ExpandKey(keyBytes[:])
	simon64Encrypt(block[:], &rk)
	if gotX, gotY := le64(block[0:]), le64(block[8:]); gotX != 6071150433487837324 || gotY != 2027321285990159935 {
		t.Fatalf("simon = (%d,%d)", gotX, gotY)
	}
}

// Argus ciphertext x3 (hongguo-web selftest §23, installId = query iid):
// our playbackArgus is byte-identical to the independent implementation
// for the same inputs. Expected values were produced by running
// hongguo-web's Argus.sign with installId set to the query's iid.
func TestThirdPartyArgusCiphertextIid(t *testing.T) {
	cases := []struct {
		query     string
		ts        uint32
		randField uint32
		want      string
	}{
		{"aid=1967&device_id=dev_aaaaaaaa&iid=111", 1700000000, 659662259,
			"8oF304qEDbfv2tmuZJhSIR1pFbZa9D3QxvEEiVNrm54Av877F40mKNw0TvKKIWEIod2TkiLHixpM/c7R/aH6SN4vNA1rmBvt6FoGwDuVmfhMF9iiybRqoTUi2RbP8uE5ALD4Ab7uj/YzTRotQ6Pcg5DHng6zlrLi8umMY06+ej6UDAUZ5SJhbxRwtrH6xnwiVN2oHb48o0UuVo+5NzLAfo7m0RTVrlv1tqexZboMHKNDJ39b8HlSahjZyJ5/ETs3dVZeoQ3MPF7vQE6qDjGksCd8"},
		{"aid=1967&device_id=X&iid=333", 1234567890, 554000487,
			"8oGWgilKQHD4eCdd0VB0vBSbTAkv/3xWE2YWJkxic35CgaMrY1v4fVT5HrbXQE4QlIfK6FTMUF9pUa7KRXyi1uCyUOS3KxFOoJFV2kptP6PxSDEbyT608KQP3QdK5TAlgXZM/GgRgXCdllgggntyC3YvAd3FRMENW0jxiycEnezG5Emvdl4SEZb++SlOofGgJk80dHdNz+U9Bp2CV6i/ZVujA31am43zWnG0XeFeASmzyjAj/qpQx4zCGqu7P2zDEh4="},
		{"aid=1967&device_id=test_device_id&iid=456&version_name=6.5.1.32", 1700000000, 420072733,
			"8oEW98egusY+LFvG7FFEoEjWcAaUPwMYvSaUAPMjZlDHFLym+SNc1mES8n5pnLDTJNKYwOWHmV3quQyn34k79SOtqQithszFVPUw2qSGcAmPoAPjQfboxdkuLEyJL1nKTqeRtwVwO12QW/OYLSLSs01xKHC7tprIfgJIP6s3KZr6HJ8gxovPK9/0x5sblURHMyMiWMK+xisuPn3NV8fjEPH+ZNHZvfEY1VSjhBn85ItZaMh1lI83sBr+6Gz5C349vsuRfHJfix85b5b8LicCdSjJ"},
	}
	for i, c := range cases {
		if got := playbackArgus(c.query, nil, c.ts, c.randField); got != c.want {
			t.Errorf("vector %d: Argus differs from independent implementation", i)
		}
	}
}

// zfdang V5 F13 fixtures (32 entries, all raw nibble 12): the V5 branch-0
// path reproduces every digest's first 16 bytes. The fixture has no
// nibble-5 entry, so variant 5 is covered by f13_v5_test.go instead.
func TestThirdPartyZfdangF13(t *testing.T) {
	raw, err := os.ReadFile("testdata/thirdparty-f13-v5.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		TS     uint32 `json:"ts"`
		Query  string `json:"query"`
		Body   string `json:"body"`
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 32 {
		t.Fatalf("want 32 entries, got %d", len(entries))
	}
	for i, e := range entries {
		qh, err := hex.DecodeString(e.Query)
		if err != nil {
			t.Fatal(err)
		}
		bh, err := hex.DecodeString(e.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got := f13V5Variant(qh, bh, e.TS); got != 12 {
			t.Errorf("entry %d: nibble = %d, want 12 (fixture covers branch 0 only)", i, got)
		}
		if got := hex.EncodeToString(hashF13Profile(qh, bh, e.TS, true)[:16]); got != e.Digest {
			t.Errorf("entry %d: F13 digest = %s, want %s", i, got, e.Digest)
		}
	}
}

// zfdang V5 AES-V3 carrier fixtures (4 entries, ts 1800000000-1800000003,
// covering all four ts&3 table selectors): encrypt reproduces the
// 301-byte ciphertext (key-last-byte prefix + 300 transformed bytes).
func TestThirdPartyZfdangCarrier(t *testing.T) {
	isolatePlaybackSession(t)
	raw, err := os.ReadFile("testdata/thirdparty-carrier-v5.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		TS        uint32 `json:"ts"`
		Source    string `json:"source"`
		Key       string `json:"key"`
		IV        string `json:"iv"`
		Encrypted string `json:"encrypted"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("want 4 entries, got %d", len(entries))
	}
	for i, e := range entries {
		key, _ := hex.DecodeString(e.Key)
		iv, _ := hex.DecodeString(e.IV)
		src, _ := hex.DecodeString(e.Source)
		if got := hex.EncodeToString(newSigningCarrier(key, e.TS, true).encrypt(src, iv)); got != e.Encrypted {
			t.Errorf("entry %d: carrier mismatch", i)
		}
	}
}

// THL black-box oracle (2026-12-08): the portable signer's x-medusa for
// the fixed inputs below has prefix
// 05f153652dba1caf49845e263f44fd49229c9f33 (le32(5) || magic, ts-XORed).
// Our buildMobileMedusa must produce the same 20-byte prefix: same
// version word, same magic, same ts-XOR. The full outputs cannot match
// byte-for-byte — THL draws its own randoms and a per-call sequence
// counter, and its message carries no env/state block, so its envelope
// is ~204 bytes against our ~694 — but the deterministic prefix is the
// part both sides must agree on, and it does.
func TestThirdPartyTHLMedusaPrefix(t *testing.T) {
	isolatePlaybackSession(t)
	query := "aid=1967&device_id=7000000000000000001&iid=7000000000000000002&version_name=6.5.1.32&ts=1700000000"
	dev := &device{DeviceID: "7000000000000000001", IID: "7000000000000000002"}
	fixed := func() uint32 { return 0x12345678 }
	m := buildMobileMedusa(query, nil, 1700000000, dev, "A123456789012345678901234", 1700000000000, fixed)
	rawMed, err := base64.StdEncoding.DecodeString(m)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(rawMed[:20]); got != "05f153652dba1caf49845e263f44fd49229c9f33" {
		t.Fatalf("medusa prefix = %s", got)
	}
	// Trailer marker: [random&0xff, random>>8, 0, 1] for the fixed random.
	if got := hex.EncodeToString(rawMed[20:24]); got != "78560001" {
		t.Fatalf("medusa marker = %s", got)
	}
}

// THL black-box oracle (2026-12-08): the portable signer's x-helios for
// ts=1700000000 is "Wfhj4xZfxpmhzWles+60LGZQcOtpIhMelfOuAbdPeFJvKoRl"; its
// first 4 bytes are the random (LE 3814979673). Replaying that random
// through our heliosWithLicense with the V5 license 646637794 reproduces
// it byte-for-byte. (THL's x-ladon/x-argus are NOT usable here: they are
// 4-byte epoch placeholders, BE32/LE32(ts), not real signatures.)
func TestThirdPartyTHLHelios(t *testing.T) {
	const thlHelios = "Wfhj4xZfxpmhzWles+60LGZQcOtpIhMelfOuAbdPeFJvKoRl"
	if got := heliosWithLicense(1700000000, 3814979673, "646637794"); got != thlHelios {
		t.Fatalf("helios = %s", got)
	}
}
