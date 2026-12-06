package main

import (
	"os"
	"path/filepath"
	"strings"
)

// exeDir is the directory holding the running executable.
func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}

// portableMode is whether the app runs portable: a portable.txt marker
// sits next to the exe, or the exe filename itself contains "portable"
// (the standalone portable release, e.g.
// zeroplayer-portable-1.0.1-windows-amd64.exe, which ships as a single
// file with no marker). The app then keeps config, cache and covers
// beside the exe (in data/), never in the OS user dirs, so deleting the
// folder leaves nothing behind. Tests set configOverride, which
// disables it.
func portableMode() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return portableModeFor(exe)
}

// portableModeFor decides portable mode for a given exe path.
func portableModeFor(exe string) bool {
	if configOverride != "" || exe == "" {
		return false
	}
	if strings.Contains(strings.ToLower(filepath.Base(exe)), "portable") {
		return true
	}
	_, err := os.Stat(filepath.Join(filepath.Dir(exe), "portable.txt"))
	return err == nil
}

// portableDataDir is where a portable app keeps everything.
func portableDataDir() string { return filepath.Join(exeDir(), "data") }

// configDir is where settings, history, seasons and device files live:
// beside the exe for a portable app, the OS user config dir otherwise.
func configDir() string {
	if configOverride != "" {
		return configOverride
	}
	if portableMode() {
		return portableDataDir()
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "smovie")
}

// cacheDirOverride, when set, is the cache base the user chose in
// settings: an absolute path, any drive or folder. Set once at startup
// from the loaded settings.
var cacheDirOverride string

// setCacheDirOverride records the cache base from settings. Only an
// absolute path counts; anything else leaves the default in place.
func setCacheDirOverride(path string) {
	if path == "" {
		return
	}
	if clean := filepath.Clean(path); filepath.IsAbs(clean) {
		cacheDirOverride = clean
	}
}

// validCacheDir is the cache base a settings value gives: the absolute
// path as written, or "" for empty or relative input.
func validCacheDir(path string) string {
	if path == "" {
		return ""
	}
	if clean := filepath.Clean(path); filepath.IsAbs(clean) {
		return clean
	}
	return ""
}

// cacheBaseDir is where the caches live: the folder the user chose, or
// next to the exe for a portable app, or the OS user cache dir.
func cacheBaseDir() string {
	if cacheDirOverride != "" {
		return cacheDirOverride
	}
	if portableMode() {
		return filepath.Join(portableDataDir(), "cache")
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "smovie")
}

// defaultCacheDir is the cache base used when the user chose none: what
// cacheBaseDir gives without an override, for the settings page to show.
func defaultCacheDir() string {
	if portableMode() {
		return filepath.Join(portableDataDir(), "cache")
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "smovie")
}
