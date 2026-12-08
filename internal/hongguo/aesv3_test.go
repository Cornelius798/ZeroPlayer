// Carrier regression tests for the AES-V3 encrypt hardening: short packed
// messages (< 248 bytes) seal through successive bit planes instead of
// panicking, and the long path is pinned byte-identical to the pre-fix
// behaviour (goldens captured from the original code, 2026-12-08).
package hongguo

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// fixedLongSource is the 600-byte input for the long-path goldens.
func fixedLongSource() []byte {
	src := make([]byte, 600)
	for i := range src {
		src[i] = byte((i*37 + 11) & 0xff)
	}
	return src
}

const (
	// carrierV5LongGolden / carrierLegacyLongGolden: encrypt output for
	// fixedLongSource() with ts=1700000000, key/iv MD5-derived from
	// mobileSignKey. Captured from the pre-hardening code; the
	// multi-plane change must not move these by a single bit.
	carrierV5LongGolden     = "964b30557a9b44e90f735875a2c7ec11361ba0addaeb14395f83a8c5f217bc6187ebd0fd1a3be489aed3f81542670cb3d7bb004d7a8fb4d9fe63686d92b75c01270b5095aadb842b4e3398b5f207ac5376dbc0e51a2b54799fc3c80522577ca3c6eb303d5a7fa4c9ee13185d92a7ccf3167b4085bacb741b3f6388add2f31c43668b90ddea1b44698ef3d8f52243ec93b7db00255a6b14bbde03084562973ce1076b50759abbe40b2f53789dd2e70c33563b80cdea0fb4597fa3e8ed0233dc81a6cbd0153a5b04abceb3183d7283acd1f75b40658aaf54f91e036885a2d77c23472b90bdcaffa4496ed3b8dd12274c7197bbe00d3a4f7499bee3082d52779cc1e60b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bde2072c51769bc0e50a2f54799ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff4193e6388add2f71c41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bce1062b50759abfe4092e53789dc2e70c31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287acd1f61b40658aafd4f91e43688db2d7fc21466b90b5daff24496e93b8dd02274c7196bbe0052a4f7499bee3082d52779cc1e60b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bde2072c51769bc0e50a2f54799e"
	carrierLegacyLongGolden = "372b70557a97c4e88e331879a2c7ec11b67bc0a5dae714395ea3e8c9f21f3e61868b90f10a3f6488aef3f81d42678cb056db20457a87b6d8fe23486992b7de01264b7095aadf04294e7398bde2072c50769bc0e50a2754791ee3e80d22577ca146eb10314a77a4c96e13785982afcef1163b6081aac7f418be63c8adc2f71e40e68bf0d1fa1f44688e93d8fd224f6c9036db40254a6796b8de0368496297bce1062b10718ab7e6082e533899c2e70e31567ba0c5ea0736587e83c8ed02375e8126ebf0112a5786a8cef358397287aed0f63b40618aafd6f81e632889b2dffc21466bd0b5caf72449eeb3f8d9022f4c70169ba0012a477498bee3082d52779cc1e60b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bde2072c51769bc0e50a2f54799ec3e80d32577ca1c6eb10355a7fa4c9ee13385d82a7ccf1163b6085aacff4193e6388add2f71c41668bb0d5fa1f44698eb3d8fd22476c91b6db00254a6f94b9de03284d7297bce1062b50759abfe4092e53789dc2e70c31567ba0c5ea0f34597ea3c8ed12375c81a6cbf0153a5f84a9cef3183d6287acd1f61b40658aafd4f91e43688db2d7fc21466b90b5daff24496e93b8dd02274c7196bbe0052a4f7499bee3082d52779cc1e60b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bde2072c51769bc0e50a2f54799e"
)

// TestCarrierLongMessageGolden pins the long path (plane 0 only) for both
// carriers: the multi-plane hardening must leave 248+-byte messages
// byte-identical.
func TestCarrierLongMessageGolden(t *testing.T) {
	src := fixedLongSource()
	key, iv := md5.Sum(mobileSignKey[:16]), md5.Sum(mobileSignKey[16:])
	ts := uint32(1700000000)
	if got := hex.EncodeToString(newSigningCarrier(key[:], ts, true).encrypt(src, iv[:])); got != carrierV5LongGolden {
		t.Fatalf("V5 long-path golden mismatch")
	}
	if got := hex.EncodeToString(newSigningCarrier(key[:], ts, false).encrypt(src, iv[:])); got != carrierLegacyLongGolden {
		t.Fatalf("legacy long-path golden mismatch")
	}
}

// TestCarrierShortMessageMatchesTHL runs the production V5 carrier over
// THL's short packed messages (179 bytes) and checks the seal against
// the THL oracle outputs byte-for-byte: oracle medusa is
// prefix(20) + marker(4) + keyLast(1) + embedded, and production
// encrypt returns keyLast + embedded.
func TestCarrierShortMessageMatchesTHL(t *testing.T) {
	for _, g := range thlOracleGroups {
		bh := signingBodyHash(g.body)
		qh := sm3([]byte(g.query))
		f13 := thlF13(qh, bh[:], g.ts)
		message := thlMedusaMessage(qh, f13, g.ts, g.deviceID, g.counter, g.randoms[0])
		hash, seed := medusaHashSeed(mobileSignKey, g.randoms[1])
		transformed := medusaTransform(medusaFlags(), message, hash, seed)
		check := medusaCheck(qh[0], f13[0])
		packed := join([]byte{v5MedusaHead}, le32(g.randoms[2]), le32(check), transformed, []byte{byte(g.randoms[1] >> 16), byte(g.randoms[1] >> 24)})
		if len(packed) >= 248 {
			t.Fatalf("%s: packed message %d bytes, not a short-path test", g.name, len(packed))
		}
		key, iv := md5.Sum(mobileSignKey[:16]), md5.Sum(mobileSignKey[16:])
		got := newSigningCarrier(key[:], g.ts, true).encrypt(packed, iv[:])
		raw, err := base64.StdEncoding.DecodeString(g.medusa)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != hex.EncodeToString(raw[24:]) {
			t.Errorf("%s: short-message seal mismatch\n got %x\nwant %x", g.name, got, raw[24:])
		}
	}
}

// TestCarrierShortMessageNoPanic: the legacy carrier and degenerate
// inputs must seal without panicking, deterministically, and return
// keyLast + the (possibly partially embedded) message.
func TestCarrierShortMessageNoPanic(t *testing.T) {
	src := make([]byte, 179)
	for i := range src {
		src[i] = byte((i*13 + 7) & 0xff)
	}
	key, iv := md5.Sum(mobileSignKey[:16]), md5.Sum(mobileSignKey[16:])
	ts := uint32(1700000000)
	a := newSigningCarrier(key[:], ts, false)
	got1 := a.encrypt(src, iv[:])
	got2 := a.encrypt(src, iv[:])
	if len(got1) != 1+len(src) {
		t.Fatalf("legacy short output length %d, want %d", len(got1), 1+len(src))
	}
	if hex.EncodeToString(got1) != hex.EncodeToString(got2) {
		t.Fatal("legacy short seal is not deterministic")
	}
	tiny := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	got3 := a.encrypt(tiny, iv[:])
	if len(got3) != 1+len(tiny) {
		t.Fatalf("tiny output length %d, want %d", len(got3), 1+len(tiny))
	}
}
