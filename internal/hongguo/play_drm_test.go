package hongguo

import (
	"encoding/hex"
	"testing"
)

// The live vector from the upstream SDK's spade tests, verified through the
// fork's own deriveContentKey (which delegates to the vendored internal/drm).
func TestDeriveContentKeyMatchesLiveVector(t *testing.T) {
	k, err := deriveContentKey("nLwSxG6JI85zhT//c7AK4HauO+lzrg7TdZwO0XWrP+J0pDypqQ==")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(k); got != "1be760855c48a8c86000eeb8c5bb1010" {
		t.Fatalf("key = %q, want 1be760855c48a8c86000eeb8c5bb1010", got)
	}
}

func TestDeriveContentKeyRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", "not base64!!", "AAAA", "MTIzNDU2Nzg5MDEyMzQ1Ng=="} {
		if _, err := deriveContentKey(bad); err == nil {
			t.Fatalf("deriveContentKey(%q) = nil error", bad)
		}
	}
}
