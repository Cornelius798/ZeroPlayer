package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var (
	videoCacheSizes  = []int64{1 << 30, 2 << 30, 5 << 30, 10 << 30}
	videoCacheLabels = []string{"1 GB", "2 GB", "5 GB", "10 GB"}
)

// cacheMaxAgeOptions lists the ages after which a cached video not
// watched is deleted at startup; 0 disables it. cacheMaxAgeLabels is
// the same list for the settings page.
var (
	cacheMaxAgeOptions = []int{0, 7, 30, 90}
	cacheMaxAgeLabels  = []string{"不清理", "7 天", "30 天", "90 天"}
)

const defaultVideoCache = 1
const defaultCacheMaxAge = 2 // 30 days, cacheMaxAgeOptions[2]

// searchSourceApp and searchSourceSite are the settings-page index for
// which search backend to try first: the signed app search (default),
// or the official site through the hidden WebView2 fallback. The other
// one is tried when the first fails, so search keeps working either way.
const (
	searchSourceApp  = 0
	searchSourceSite = 1
)

var searchSourceLabels = []string{"App", "官网 (WebView2)"}

// cacheMaxAgeIndex is the settings-page index for a number of days, or
// the 30-day one when the days are not one of the choices.
func cacheMaxAgeIndex(days int) int {
	for i, d := range cacheMaxAgeOptions {
		if d == days {
			return i
		}
	}
	return defaultCacheMaxAge
}

// settings are the user's choices, kept across launches.
type settings struct {
	AutoNext   bool `json:"autoNext"`
	VideoCache int  `json:"videoCache"` // index of videoCacheSizes
	// Quality is the highest resolution to play, the shorter side in
	// pixels; 0 for the highest there is.
	Quality int `json:"quality,omitempty"`
	// HoldLock keeps 2x on once → or space is held 3 seconds, until a key.
	HoldLock bool `json:"holdLock,omitempty"`
	// PanelFullScreen is macOS's experiment: the app, not WKWebView, fills
	// the screen with the player, with the episode's panel beside it.
	// Windows and Linux always have it.
	PanelFullScreen bool `json:"panelFullScreen,omitempty"`
	// CacheDir is the cache base the user chose: an absolute path, any
	// drive or folder; "" for the default (next to the exe when portable,
	// the OS user cache dir otherwise). It takes effect on restart.
	CacheDir string `json:"cacheDir,omitempty"`
	// CacheMaxAgeDays is how long a cached video stays once it was last
	// watched: older ones are deleted at startup. 0 disables it.
	CacheMaxAgeDays int `json:"cacheMaxAgeDays"`
	// HEVCInstallerPrompted is whether the App Installer was already
	// opened once for the HEVC Video Extension: it only ever pops once.
	HEVCInstallerPrompted bool `json:"hevcInstallerPrompted,omitempty"`
	// SearchSource is which search backend to try first: searchSourceApp
	// (signed app search) or searchSourceSite (official site via the
	// hidden WebView2). The other one is the fallback when the first fails.
	SearchSource int `json:"searchSource,omitempty"`
}

func defaultSettings() settings {
	return settings{AutoNext: true, VideoCache: defaultVideoCache, CacheMaxAgeDays: cacheMaxAgeOptions[defaultCacheMaxAge]}
}

// configOverride, when set, is where settings and history are kept
// instead: for tests.
var configOverride string

func loadSettings() settings {
	s := defaultSettings()
	if data, err := os.ReadFile(filepath.Join(configDir(), "settings.json")); err == nil {
		_ = json.Unmarshal(data, &s)
	}
	if s.VideoCache < 0 || s.VideoCache >= len(videoCacheSizes) {
		s.VideoCache = defaultVideoCache
	}
	if s.Quality < 0 {
		s.Quality = 0
	}
	// A cache folder must be absolute; a relative one is ignored.
	s.CacheDir = validCacheDir(s.CacheDir)
	if s.CacheMaxAgeDays < 0 || s.CacheMaxAgeDays > 365 {
		s.CacheMaxAgeDays = cacheMaxAgeOptions[defaultCacheMaxAge]
	}
	if s.SearchSource < searchSourceApp || s.SearchSource > searchSourceSite {
		s.SearchSource = searchSourceApp
	}
	return s
}

var settingsMu sync.Mutex

func saveSettings(s settings) {
	go func() {
		settingsMu.Lock()
		defer settingsMu.Unlock()
		data, _ := json.MarshalIndent(s, "", "  ")
		p := filepath.Join(configDir(), "settings.json")
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if os.WriteFile(p+".tmp", data, 0o644) == nil {
			_ = os.Rename(p+".tmp", p)
		}
	}()
}

// syncSettings saves the settings once they changed; the view calls it,
// as switches change them in place.
func (a *app) syncSettings() {
	cur := settings{
		AutoNext:              a.autoNext,
		VideoCache:            a.videoCache,
		Quality:               a.quality,
		HoldLock:              a.holdLock,
		PanelFullScreen:       a.panelFull,
		CacheDir:              validCacheDir(a.cacheDir),
		CacheMaxAgeDays:       cacheMaxAgeOptions[a.cacheMaxAge],
		HEVCInstallerPrompted: a.hevcPrompted,
		SearchSource:          a.searchSource,
	}
	if cur == a.saved {
		return
	}
	if cur.HoldLock != a.saved.HoldLock || cur.AutoNext != a.saved.AutoNext {
		a.server.setPrefs(cur.HoldLock, cur.AutoNext)
		a.tellPlayer("smovie.holdLock", cur.HoldLock)
		a.tellPlayer("smovie.autoNext", cur.AutoNext)
	}
	if cur.PanelFullScreen != a.saved.PanelFullScreen {
		a.server.hostFS.Store(a.hostFullScreen())
		a.tellPlayer("smovie.hostFS", a.hostFullScreen())
	}
	if cur.VideoCache != a.saved.VideoCache {
		a.lib.setLimit(videoCacheSizes[cur.VideoCache])
	}
	if cur.CacheMaxAgeDays != a.saved.CacheMaxAgeDays {
		a.lib.setMaxAgeDays(cur.CacheMaxAgeDays)
		go a.lib.prune()
	}
	a.saved = cur
	saveSettings(cur)
}

// usage is what the caches take on disk, measured off the main thread.
type usage struct {
	images, videos int64
	measuring      bool
}

func (a *app) measureUsage() {
	if a.usage.measuring {
		return
	}
	a.usage.measuring = true
	go func() {
		img, vid := a.images.diskUsage(), a.lib.usage()
		a.win.Update(func() { a.usage = usage{images: img, videos: vid} })
	}()
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
