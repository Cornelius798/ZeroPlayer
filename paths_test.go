package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateLegacyDir(t *testing.T) {
	base := t.TempDir()
	getDir := func() (string, error) { return base, nil }

	// Old dir exists, new does not: the old dir moves over.
	oldPath := filepath.Join(base, "smovie")
	if err := os.MkdirAll(oldPath, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(oldPath, "settings.json")
	if err := os.WriteFile(marker, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	migrateLegacyDir(getDir)
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("old dir still exists after migration: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "ZeroPlayer", "settings.json")); err != nil {
		t.Fatalf("migrated file missing: %v", err)
	}

	// New dir already exists: the old dir is left alone.
	oldPath2 := filepath.Join(base, "smovie")
	if err := os.MkdirAll(oldPath2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldPath2, "keep.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	migrateLegacyDir(getDir)
	if _, err := os.Stat(filepath.Join(oldPath2, "keep.txt")); err != nil {
		t.Fatalf("old dir was moved even though the new dir exists: %v", err)
	}

	// Neither exists: nothing to do, and no error.
	if err := os.RemoveAll(oldPath2); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(base, "ZeroPlayer")); err != nil {
		t.Fatal(err)
	}
	migrateLegacyDir(getDir)
}
