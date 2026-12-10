package main

import (
	"os"
	"path/filepath"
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
// sits next to the binary. The app then keeps config, cache and covers
// beside the binary (in data/), never in the OS user dirs, so deleting
// the folder leaves nothing behind. Tests set configOverride, which
// disables it.
func portableMode() bool {
	if configOverride != "" {
		return false
	}
	bin, err := os.Executable()
	if err != nil || bin == "" {
		return false
	}
	return hasPortableMarker(bin)
}

// hasPortableMarker reports whether a portable.txt marker sits next to
// the given binary.
func hasPortableMarker(path string) bool {
	_, err := os.Stat(filepath.Join(filepath.Dir(path), "portable.txt"))
	return err == nil
}

// portableDataDir is where a portable app keeps everything.
func portableDataDir() string { return filepath.Join(exeDir(), "data") }

// migrateLegacyDirs moves the old "smovie" user dirs to "ZeroPlayer"
// the first time the renamed app runs, so existing settings, history
// and caches survive the rename. It runs once at startup, before any
// path is read, and only for the installed (non-portable) layout; a
// portable app keeps everything beside the exe and never used them.
// If the new dir already exists, or the old one is gone, it does
// nothing; a failed rename just means the app starts fresh.
func migrateLegacyDirs() {
	if configOverride != "" || portableMode() {
		return
	}
	migrateLegacyDir(os.UserConfigDir)
	migrateLegacyDir(os.UserCacheDir)
}

func migrateLegacyDir(getDir func() (string, error)) {
	dir, err := getDir()
	if err != nil {
		return
	}
	oldPath := filepath.Join(dir, "smovie")
	newPath := filepath.Join(dir, "ZeroPlayer")
	if _, err := os.Stat(newPath); err == nil {
		return
	}
	if _, err := os.Stat(oldPath); err != nil {
		return
	}
	_ = os.Rename(oldPath, newPath)
}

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
	return filepath.Join(dir, "ZeroPlayer")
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
	return filepath.Join(base, "ZeroPlayer")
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
	return filepath.Join(base, "ZeroPlayer")
}
