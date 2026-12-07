// Golden vectors for the signing primitives that had no fixed-input
// coverage (spec ~/workspace/scratch/zeroplayer-signing-spec-20261207.md §8
// gaps G1/G2/G4). These pin the exact wire output for fixed inputs, so a
// Phase 2 rewrite regression is caught by unit tests, not only by the live
// contract test.
//
// Provenance:
//   - G1: own-oracle golden — generated from buildMobileMedusa at v1.0.9
//     (embedded profile 2026.12.07-1, field-21 369, flags all zero).
//     Its components are independently pinned (SM3 standard vectors,
//     AES-V3 carrier + F13 vectors in testdata/playback-v5.json, xmxor
//     cross-checked against MyDouyin hgsign in G4). If the embedded
//     profile changes, regenerate this value deliberately — do not just
//     edit the expectation to match new code without understanding why
//     it changed.
//   - G2: cross-checked against an independent Python reimplementation
//     of fullMobileGorgon (MD5 + RC4 + the byte transform). NOTE: the
//     transform mutates the buffer in place, ascending, so the last byte
//     depends on the already-transformed first byte — a reimplementation
//     must preserve that order.
//   - G4: cross-checked against MyDouyin's hgsign xmxor
//     (internal/hg/hgsign/medusa.go, Apache-2.0) — both cases match
//     byte-for-byte, so xmxor is independently confirmed, not just
//     self-consistent.
package hongguo

import (
	"encoding/hex"
	"testing"
)

const (
	goldenQuery   = "_rticket=1800000000016&aid=8662&app_name=novelread&cdid=synthetic&channel=vivo_8662_64&device_id=1234567890123456789&device_platform=android&device_type=PGT-AN10&iid=2345678901234567890&os_version=12&update_version_code=74332&version_code=74332&version_name=7.4.3.32"
	goldenBodyHex = "1f8b08000000000000ff5490414ec4300c45efe27517ed30ab5c0521cb1dff56166e1225990818f5ee0828456cbf9f9fadffa0d93e384b918dc283144dcc39cb0aee28d552a4300ea4e876033b3a9cc234905a95d9c16aebcab549a3b08857fc4dba291217b834f09cd2eb49444059dc0f44b158b4f67daa95fb2fb0e52b8bdb1acfbd7b05a7cad9e51de55f5a513a0a6bac67fce3ce2e6d4965a3308d97eb3e9016ae374450a0c333d0666fd0e31953de247f55318de395c2334d97277ad9f7cf0100d3f1578129010000"
	// G1: complete V5 Medusa (x-medusa) for the fixed inputs below.
	goldenV5Medusa = "BdJJay2ZBqFJp0QoP2fnRyK/hT14VgABicp4ViQSgeoBWByYTZIqHsrunMTP3AltizZ3J0PzhVQwIle39G3RYSQCVwZN4mcs4b7CbeP4IS+bXeO2lzWSfTzYb1f8DzSxpfb17+xKpm6DfK+xtLW3xMy3RV183LYbyEYjVXTXvqDFsr/44xpob7O8RmbqBX2oKxSWKECbEAmn7O3H0CdQj6wroaia/idzUJa+0uT+SNNSZ98lEhhMV/5DiqBgr1YsMOiR9/v3QeOdGCHo3Kt1esFlJerIoeJewD9bEzQbI4bBVyPph2j9DT0fnlRzwa0htHFiGCqiDebqM8DudJ3kJJa/Diz8/jpbQZj5VGF7X51zy5g/4qy/QZG8xckLO+9QL4VQDGiFtIwlSZTCDMGUIPhyYILcYDlJH4llfTZfahMd/PthQWBCHf7ZZLnxtkP2mfYSA04waDLN9BTRy9zQ2wZUYH6olmvVm77KSYfcIJRQSQ8B2FRklXD1z5hePuDZmEbDmeAfdUcBiKaV86pZ2lXqacCtGDi6xl+QWyR7oGJFK1HsSJMwXVt4WEExDjx/J8B1m6IwtNoKLfei/aIV+vCCPFzVpoVyDKpZWJi4EsGkSLaH2VTVMk5jxVoUh/bix1fBFmoo7aHMxFY3gFacMM81ottTVFdgCNOqsXCCyxBF4sQ3psUHHeTNnC6PjRsO7DuJsIRfgxuKgBJOgB4H5fQj9WxFOkqxuQ/i+NMweOKF5UF39mTTY2Rjmi9Vuf1lDz1v6v/ceXF63bezLaaOlucxOBA4ftXxcb01glPmhyMZVwO7HuENWk0kBgZ2SnKwwJi0qQ8LOzWUszOsHyg+RTOEkynvp45Tnf8vCQKgVaQjU62fe0esn0sBRrmuJXrT45DjOAwTJt2DPE8VX9j//l/Y//40Eg=="
	// G2: full-mobile Gorgon for the same query/body/ts, nonce 0x1234.
	goldenFullMobileGorgon = "8404341200006fd0061054d231446cd2d0002a67db49baf762cb"
)

func goldenDevice() *device {
	return &device{DeviceID: "1234567890123456789", IID: "2345678901234567890", CDID: "synthetic", Cookie: "ttreq=anonymous"}
}

// TestGoldenV5Medusa (G1): the complete V5 Medusa output for fixed inputs.
func TestGoldenV5Medusa(t *testing.T) {
	isolatePlaybackSession(t)
	body, err := hex.DecodeString(goldenBodyHex)
	if err != nil {
		t.Fatal(err)
	}
	dev := goldenDevice()
	ts := uint32(1800000000)
	fixedRandom := func() uint32 { return 0x12345678 }
	got := buildMobileMedusa(goldenQuery, body, ts, dev, "synthetic", int64(ts)*1000, fixedRandom)
	if got != goldenV5Medusa {
		t.Fatalf("V5 Medusa golden mismatch:\n got %s\n want %s", got, goldenV5Medusa)
	}
	// Determinism: same fixed inputs must reproduce the same output.
	got2 := buildMobileMedusa(goldenQuery, body, ts, dev, "synthetic", int64(ts)*1000, fixedRandom)
	if got2 != got {
		t.Fatal("V5 Medusa is not deterministic for fixed inputs")
	}
	// Binding: changing any input must change the output.
	other := *dev
	other.DeviceID = "3456789012345678901"
	cases := []struct {
		name string
		q    string
		b    []byte
		s    uint32
		d    *device
		r    uint32
	}{
		{"query", goldenQuery + "&changed=1", body, ts, dev, 0x12345678},
		{"body", goldenQuery, append(append([]byte(nil), body...), 0), ts, dev, 0x12345678},
		{"ts", goldenQuery, body, ts + 1, dev, 0x12345678},
		{"device", goldenQuery, body, ts, &other, 0x12345678},
		{"random", goldenQuery, body, ts, dev, 0x87654321},
	}
	for _, tc := range cases {
		if buildMobileMedusa(tc.q, tc.b, tc.s, tc.d, "synthetic", int64(tc.s)*1000, func() uint32 { return tc.r }) == goldenV5Medusa {
			t.Fatalf("V5 Medusa golden did not bind %s", tc.name)
		}
	}
}

// TestGoldenFullMobileGorgon (G2): full-mobile Gorgon for fixed inputs.
func TestGoldenFullMobileGorgon(t *testing.T) {
	body, err := hex.DecodeString(goldenBodyHex)
	if err != nil {
		t.Fatal(err)
	}
	if got := fullMobileGorgon(goldenQuery, body, 1800000000, 0x1234); got != goldenFullMobileGorgon {
		t.Fatalf("full-mobile Gorgon golden mismatch:\n got %s\n want %s", got, goldenFullMobileGorgon)
	}
	if got := fullMobileGorgon(goldenQuery, body, 1800000000, 0x1235); got == goldenFullMobileGorgon {
		t.Fatal("full-mobile Gorgon did not bind the nonce")
	}
	if got := fullMobileGorgon(goldenQuery, body, 1800000001, 0x1234); got == goldenFullMobileGorgon {
		t.Fatal("full-mobile Gorgon did not bind ts")
	}
}

// TestGoldenXmxor (G4): xmxor for two fixed message/key pairs.
func TestGoldenXmxor(t *testing.T) {
	msg1 := make([]byte, 32)
	key1 := make([]byte, 32)
	for i := range msg1 {
		msg1[i] = byte(i)
		key1[i] = byte(i)
	}
	if got := hex.EncodeToString(xmxor(msg1, key1)); got != "d4fd5278de68df711e691a2e104c02ab276a07ab3db4f406963ee4e6a0099097" {
		t.Fatalf("xmxor case 1 mismatch:\n got %s", got)
	}
	msg2 := []byte("The quick brown fox jumps over the lazy dog. 0123456789abcdef")
	key2 := sm3([]byte("golden-xmxor-key"))
	if got := hex.EncodeToString(xmxor(msg2, key2)); got != "27f9ddd859c5a6b8d4849036b3cd4833fdca98cd950834f03347fa5e650238f6291eb29f164a9fbf07eaaf2e88357d5e1c2fd595a73e9f5b696f2a6616" {
		t.Fatalf("xmxor case 2 mismatch:\n got %s", got)
	}
	// xmxor must not mutate its inputs.
	origMsg, origKey := append([]byte(nil), msg1...), append([]byte(nil), key1...)
	xmxor(msg1, key1)
	for i := range msg1 {
		if msg1[i] != origMsg[i] || key1[i] != origKey[i] {
			t.Fatal("xmxor mutated its input")
		}
	}
}
