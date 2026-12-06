package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestValidCacheDir: only an absolute path counts as a cache folder.
func TestValidCacheDir(t *testing.T) {
	if got := validCacheDir(""); got != "" {
		t.Errorf("empty: got %q, want empty", got)
	}
	if got := validCacheDir("relative/path"); got != "" {
		t.Errorf("relative: got %q, want empty", got)
	}
	// An absolute path passes through (any drive or folder on Windows).
	abs := filepath.Join(t.TempDir(), "cache")
	if got := validCacheDir(abs); got != abs {
		t.Errorf("absolute: got %q, want %q", got, abs)
	}
}

// TestCacheDirOverride: a chosen folder wins; a relative one is ignored.
func TestCacheDirOverride(t *testing.T) {
	old := cacheDirOverride
	defer func() { cacheDirOverride = old }()

	dir := t.TempDir()
	setCacheDirOverride(dir)
	if got := cacheBaseDir(); got != dir {
		t.Errorf("override: got %q, want %q", got, dir)
	}
	setCacheDirOverride("relative/path")
	if got := cacheBaseDir(); got != dir {
		t.Errorf("relative override must be ignored: got %q, want %q", got, dir)
	}
}

// TestPortableModeFor: the exe filename alone marks a portable release,
// and a portable.txt marker next to a plain exe does the same.
func TestPortableModeFor(t *testing.T) {
	old := configOverride
	configOverride = ""
	defer func() { configOverride = old }()

	// A portable-named exe is portable with no marker file anywhere.
	if !portableModeFor(filepath.Join(t.TempDir(), "zeroplayer-portable-1.0.1-windows-amd64.exe")) {
		t.Error("portable-named exe must be portable")
	}
	if !portableModeFor(filepath.Join(t.TempDir(), "ZeroPlayer-PORTABLE.exe")) {
		t.Error("portable check must be case-insensitive")
	}
	// A plain exe with no marker is not portable.
	dir := t.TempDir()
	if portableModeFor(filepath.Join(dir, "ZeroPlayer.exe")) {
		t.Error("plain exe with no portable.txt must not be portable")
	}
	// A portable.txt marker next to a plain exe makes it portable.
	if err := os.WriteFile(filepath.Join(dir, "portable.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !portableModeFor(filepath.Join(dir, "ZeroPlayer.exe")) {
		t.Error("portable.txt next to the exe must make it portable")
	}
}

// TestConfigDirOverride: tests keep the OS dirs out of the way.
func TestConfigDirOverride(t *testing.T) {
	old := configOverride
	defer func() { configOverride = old }()
	configOverride = t.TempDir()
	if got := configDir(); got != configOverride {
		t.Errorf("configDir: got %q, want %q", got, configOverride)
	}
	if portableMode() {
		t.Error("portableMode must be false when configOverride is set")
	}
}

// writeCacheFile makes a .mp4 of size bytes, last used at mod.
func writeCacheFile(t *testing.T, dir, name string, size int64, mod time.Time) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// TestPruneToCounts: the oldest go first, and the counts are reported.
func TestPruneToCounts(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeCacheFile(t, dir, "old.mp4", 100, now.Add(-48*time.Hour))
	writeCacheFile(t, dir, "mid.mp4", 100, now.Add(-24*time.Hour))
	writeCacheFile(t, dir, "new.mp4", 100, now)
	l := &library{dir: dir, jobs: map[string]*job{}, quals: map[string][]int{}}
	removed, freed := l.pruneTo(150)
	if removed != 2 || freed != 200 {
		t.Errorf("pruneTo(150): removed %d freed %d, want 2 and 200", removed, freed)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.mp4")); !os.IsNotExist(err) {
		t.Error("old.mp4 should be gone")
	}
	if _, err := os.Stat(filepath.Join(dir, "mid.mp4")); !os.IsNotExist(err) {
		t.Error("mid.mp4 should be gone")
	}
	if _, err := os.Stat(filepath.Join(dir, "new.mp4")); err != nil {
		t.Error("new.mp4 should stay")
	}
}

// TestPruneAged: videos not watched in maxAge go, even under the cap.
func TestPruneAged(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeCacheFile(t, dir, "stale.mp4", 100, now.Add(-40*24*time.Hour))
	writeCacheFile(t, dir, "fresh.mp4", 100, now.Add(-2*24*time.Hour))
	l := &library{dir: dir, jobs: map[string]*job{}, quals: map[string][]int{}}
	removed, freed := l.pruneAged(30 * 24 * time.Hour)
	if removed != 1 || freed != 100 {
		t.Errorf("pruneAged(30d): removed %d freed %d, want 1 and 100", removed, freed)
	}
	if _, err := os.Stat(filepath.Join(dir, "stale.mp4")); !os.IsNotExist(err) {
		t.Error("stale.mp4 should be gone")
	}
	if _, err := os.Stat(filepath.Join(dir, "fresh.mp4")); err != nil {
		t.Error("fresh.mp4 should stay")
	}
}

// TestPruneAgedKeepsPlaying: the episode playing is never aged out.
func TestPruneAgedKeepsPlaying(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writeCacheFile(t, dir, "playing.mp4", 100, now.Add(-40*24*time.Hour))
	l := &library{dir: dir, jobs: map[string]*job{}, quals: map[string][]int{}}
	l.setPlaying("playing")
	removed, _ := l.pruneAged(30 * 24 * time.Hour)
	if removed != 0 {
		t.Errorf("playing episode must stay: removed %d", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "playing.mp4")); err != nil {
		t.Error("playing.mp4 should stay")
	}
}
