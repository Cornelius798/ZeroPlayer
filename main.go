// ZeroPlayer is a native player for Hongguo short dramas, laid out as a
// streaming service: a featured banner and rows of posters, category and
// search pages, and a player with the episode list. The interface is
// MyGo's native UI; only the <video> plays in a web view, as native UI has
// no codecs or sound.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"smovie/internal/hongguo"
)

const navHeight = 64

// mainMinWidth and mainMinHeight are the main window's minimum size,
// restored when compact mode leaves.
const (
	mainMinWidth  = 900
	mainMinHeight = 600
)

// libraryWidth and libraryHeight are the main (library) page's fixed
// window size: the library page is non-resizable at this size, and
// entering it — or launching the app — restores it. Resizing the
// watch page or compact mode never changes it.
const (
	libraryWidth  = 1280
	libraryHeight = 820
)

// feed is a list of series loaded page by page.
type feed struct {
	items      []hongguo.Series
	page       int
	totalPages int
	loading    bool
	err        string
	seq        int
	loadedAt   time.Time       // of the first page, to refresh it once old
	genres     []hongguo.Genre // a category's, to narrow it to
	// switchNote is shown in the results area while a search falls back
	// to the other source ("App 搜索失败，切换到官网搜索"); it is
	// cleared when results arrive or the search errors.
	switchNote string
}

// Feeds are keyed by what they list: a category ("real-drama"), one of
// its genres ("real-drama/clan"), a chart ("rank/hot-drama") or "search".
func rankKey(slug string) string { return "rank/" + slug }

func (f *feed) more() bool { return !f.loading && f.page < f.totalPages }

type app struct {
	win    *mygo.Window
	winCtl *windowControls
	player *mygo.WebView
	server *mediaServer
	lib    *library
	theme  *ui.Theme

	page     string // "home", a category slug, "search" or "watch"
	backTo   string // the page "watch" returns to
	query    string
	searched string

	feeds   map[string]*feed // by category slug, and "search"
	scrolls map[string]*ui.ScrollState
	hero    int // which featured series the home banner shows
	heroAt  time.Time

	images *imageCache

	history      []watched
	confirmClear bool // asking whether to empty the history

	myList       []listed
	episodeCache map[string]*hongguo.Detail // by series ID

	// The details dialog.
	detailsOpen  bool
	detailsOf    hongguo.Series
	details      *hongguo.Detail
	detailsErr   string
	detailsSeq   int
	detailsRange int

	saved      settings // as last saved
	videoCache int      // index of videoCacheSizes
	quality    int      // the highest resolution to play; 0 for any
	// searchSource is the settings-page index for which search backend
	// to try first (searchSourceApp / searchSourceSite); the other one
	// is the fallback when the first fails.
	searchSource int
	// siteView is the hidden WebView2 for the official site, created
	// lazily the first time the site search fallback is needed. It
	// loads the site's homepage so its fetch() calls run same-origin
	// in a real browser, which the site WAF accepts. siteViewOK is set
	// once the homepage has loaded.
	siteView   *mygo.WebView
	siteViewMu sync.Mutex
	siteViewOK bool
	// cacheDir is the cache base the user chose ("" for the default);
	// cacheMaxAge the settings-page index into cacheMaxAgeOptions.
	cacheDir     string
	cacheMaxAge  int
	hevcPrompted bool // the App Installer already popped once for HEVC
	hevcStatus   string
	usage        usage

	// What plays.
	series    *hongguo.Series
	detail    *hongguo.Detail
	detailErr string
	detailSeq int
	current   int // episode index
	job       *job
	playSeq   int
	aspects   map[string]float32 // width over height, by episode
	autoNext  bool
	holdLock  bool
	epRange   int // which block of 50 episodes the list shows

	// The new-shell drawer beside the player on the watch page:
	// drawerOpen shows it, drawerTab picks 选集/简介/评论/推荐，
	// drawerInit remembers whether the default (open on a wide
	// window) was decided for this series.
	drawerOpen bool
	drawerTab  int
	drawerInit bool

	// clearScreen is 清屏： the watch page shows only the picture —
	// no top strip, no drawer — and the player page hides its own
	// bar and danmaku. A click on the picture or Escape brings it
	// back, as MyDouyin's setClear does.
	clearScreen bool

	// What the site tells of series and episodes, by ID, for the watch
	// page; which comments it shows, and whether the description is open.
	infos     map[string]*loaded[hongguo.SeriesInfo]
	epInfos   map[string]*loaded[hongguo.EpisodeInfo]
	seriesTab bool
	// The seasons of collections, by album; those the user follows; and
	// whether the episode panel shows the seasons rather than episodes.
	seasons      map[string]*loaded[[]hongguo.Season]
	seasonDisk   map[string][]hongguo.Season // the seasons found before, on disk
	albums       []followed
	panelSeasons bool

	// The genre each category shows ("" for all of it), and the chart the
	// home page and the charts page show.
	genre    map[string]string
	board    string
	descOpen bool

	// The player fills the screen; the window was not in full screen
	// before, so it leaves it after.
	playerFull     bool
	windowedBefore bool
	// fullPanel shows the episode's panel beside the player in full screen.
	fullPanel bool
	// compactMode is the standalone-player mode: the main window
	// shows only the player, sized to the video, floating on top.
	// compactSavedBounds and compactSavedOnTop are the window to
	// restore when it leaves; compactSaved says the bounds were
	// saved (a fullscreen or maximized window has none to save).
	compactMode bool
	// compactEpisodes shows the episode list as a panel inside
	// compact mode, beside the player, instead of leaving compact
	// mode for the watch page's list: picking an episode plays it
	// right there and the panel closes. compactPanelW is the
	// panel's width while it is open, fixed when it opens so the
	// window widening and the aspect snap agree on it.
	compactEpisodes bool
	compactPanelW   float32
	// chromeVisible is whether the player controls are showing,
	// as the player page reports it: the compact title bar hides
	// and shows with the bottom bar, leaving only the picture.
	chromeVisible bool
	// chromeHiddenAt and topSegment wake the compact chrome when
	// the pointer moves in the top strip, which the player page
	// never sees (it is the window's drag area). The strip is
	// segmented so movement inside it counts, not just entry;
	// the time guards the pointer parked at the top when the
	// chrome hides: that is not a slide-in.
	chromeHiddenAt time.Time
	topSegment     int
	// topBarHovered keeps the chrome up while the pointer rests
	// in the compact title bar: the player page sees no movement
	// there, so its idle timer would hide the bar under the
	// pointer. chromeKeepAlive marks the repeating wake.
	topBarHovered      bool
	chromeKeepAlive    bool
	compactSaved       bool
	compactSavedBounds mygo.Rectangle
	compactSavedOnTop  bool
	// compactResizing is a programmatic compact resize in flight:
	// the window's own OnResize ignores the resize it causes, so
	// the aspect snap never chases itself.
	compactResizing bool
	// compactSnapTimer is the pending debounced aspect snap after a
	// compact resize, and compactSnapGen counts the resizes: a snap
	// only runs when the count has not moved since the timer was
	// armed, so it waits for the drag to settle.
	compactSnapTimer *time.Timer
	compactSnapGen   int
	// panelFull is the setting: on macOS, the app fills the screen with
	// the player, as hostFullScreen says.
	panelFull bool

	// updates is whether the updater runs, which it does not in tests;
	// autoUpdate whether it checks in the background, and newVersion the
	// newer version its last check found.
	updates           bool
	autoUpdate        bool
	newVersion        string
	pendingUpdate     *appUpdate
	updateDownloading bool
	updateProgress    float32
	// updatePrompt shows our own update dialog for pendingUpdate, and
	// updateDismissedFor is the version the user said not now to in
	// this run, so it is not asked again until the next launch.
	updatePrompt       bool
	updateDismissedFor string
	pendingToast       string

	// QR sign-in (web passport): the saved account, the QR image
	// being shown, its status line, and whether polling runs.
	account   *hongguo.Account
	qrImage   ui.ImageSource
	qrState   string
	qrPolling bool

	// Hot-updatable protocol policy status.
	protocolStatus   hongguo.ProtocolStatus
	protocolChecking bool
	pendingProtocol  *protocolUpdate
	protocolUpdating bool

	// Trending search queries and live search page state.
	hotSearch           *loaded[[]hongguo.HotQuery]
	searchInput         ui.Handle
	searchSuggestions   []string
	suggestSeq          int
	suggestQuery        string
	searchDebounceAt    time.Time
	searchDebounceQuery string
}

func newApp() *app {
	st := loadSettings()
	// The cache base comes from settings, before the library is made.
	setCacheDirOverride(st.CacheDir)
	a := &app{
		page:           "home",
		backTo:         "home",
		feeds:          map[string]*feed{},
		aspects:        map[string]float32{},
		scrolls:        map[string]*ui.ScrollState{},
		lib:            newLibrary(),
		theme:          netflixTheme(),
		history:        loadHistory(),
		myList:         loadMyList(),
		albums:         loadAlbums(),
		genre:          map[string]string{},
		board:          hongguo.Rankings[0].Slug,
		seasons:        map[string]*loaded[[]hongguo.Season]{},
		episodeCache:   map[string]*hongguo.Detail{},
		infos:          map[string]*loaded[hongguo.SeriesInfo]{},
		epInfos:        map[string]*loaded[hongguo.EpisodeInfo]{},
		autoNext:       st.AutoNext,
		holdLock:       st.HoldLock,
		panelFull:      st.PanelFullScreen,
		searchSource:   st.SearchSource,
		protocolStatus: hongguo.CurrentProtocolStatus(),
		saved:          st,
		videoCache:     st.VideoCache,
		cacheDir:       st.CacheDir,
		cacheMaxAge:    cacheMaxAgeIndex(st.CacheMaxAgeDays),
		hevcPrompted:   st.HEVCInstallerPrompted,
		hevcStatus:     "正在检查…",
		quality:        st.Quality,
		current:        -1,
		heroAt:         time.Now(),
	}
	a.loadAccount()
	// The saved cap and age apply at once: newLibrary only knows the
	// defaults, and the startup prune must use the user's own numbers.
	a.lib.limit.Store(videoCacheSizes[st.VideoCache])
	a.lib.maxAgeDays.Store(int64(st.CacheMaxAgeDays))
	go func() {
		if removed, freed := a.lib.prune(); removed > 0 {
			log.Printf("cache cleanup at startup: removed %d files, freed %s", removed, formatBytes(freed))
		}
	}()
	return a
}

func (a *app) feed(key string) *feed {
	f, ok := a.feeds[key]
	if !ok {
		f = &feed{}
		a.feeds[key] = f
	}
	return f
}

func (a *app) scroll(key string) *ui.ScrollState {
	s, ok := a.scrolls[key]
	if !ok {
		s = &ui.ScrollState{}
		a.scrolls[key] = s
	}
	return s
}

// loadFeed loads page of a feed; a page after the first is added to it.
func (a *app) loadFeed(key string, page int) {
	f := a.feed(key)
	f.seq++
	seq := f.seq
	f.loading, f.err = true, ""
	query := a.searched
	win := a.win
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var p *hongguo.Page
		var err error
		switch cat, genre, narrowed := strings.Cut(key, "/"); {
		case key == "search":
			p, err = a.searchSeries(ctx, query, page, func(note string) {
				if win == nil {
					return
				}
				win.Update(func() {
					if seq != f.seq {
						return
					}
					f.switchNote = note
				})
			})
		case cat == "rank":
			p, err = hongguo.Rank(ctx, genre, page)
		case narrowed:
			p, err = hongguo.BrowseGenre(ctx, cat, genre, page)
		default:
			p, err = hongguo.Browse(ctx, key, page)
		}
		if win == nil {
			return
		}
		win.Update(func() {
			if seq != f.seq {
				return
			}
			f.loading = false
			// The switch note only lives while the fallback is running;
			// results (or an error) replace it.
			f.switchNote = ""
			if err != nil {
				if page <= 1 && len(f.items) > 0 {
					// Keeps what showed, from the disk or before, as its first
					// page, and tries again in a minute.
					f.page = max(f.page, 1)
					f.loadedAt = time.Now().Add(time.Minute - catalogTTL)
					return
				}
				f.err = err.Error()
				return
			}
			if page <= 1 {
				f.loadedAt = time.Now()
				if key != "search" {
					saveCatalog(key, p)
				}
			}
			if page <= 1 {
				f.items = nil
			}
			if len(p.Genres) > 0 {
				f.genres = p.Genres
			}
			seen := map[string]bool{}
			for _, s := range f.items {
				seen[s.ID] = true
			}
			for _, s := range p.Items {
				if !seen[s.ID] {
					f.items = append(f.items, s)
				}
			}
			f.page, f.totalPages = p.Page, p.TotalPages
		})
	}()
}

// ensureFeed loads the first page of a feed once.
// A category shows at once what the disk kept of it, while it loads.
func (a *app) ensureFeed(key string) *feed {
	f := a.feed(key)
	if f.page == 0 && !f.loading && f.err == "" {
		if key != "search" && len(f.items) == 0 {
			if p, ok := loadCatalog(key); ok {
				f.items, f.page, f.totalPages, f.genres = p.Items, 1, p.TotalPages, p.Genres
				f.page = 0 // still loads it afresh below
			}
		}
		a.loadFeed(key, 1)
	}
	return f
}

// refreshFeeds loads again the first page of the lists that loaded long
// ago and showed no more of it, as the catalog and charts change.
func (a *app) refreshFeeds() {
	for key, f := range a.feeds {
		if key != "search" && f.page == 1 && !f.loading && time.Since(f.loadedAt) > catalogTTL {
			a.loadFeed(key, 1)
		}
	}
}

func (a *app) openSearch(c *ui.Context) {
	a.go_("search")
	a.scroll("search").Y = 0
	if c != nil {
		a.searchInput.Focus(c)
	}
}

func (a *app) search(q string) {
	q = strings.TrimSpace(q)
	a.searchDebounceQuery = ""
	a.searchDebounceAt = time.Time{}
	if q == "" {
		a.searched = ""
		f := a.feed("search")
		f.seq++
		f.items = nil
		f.loading = false
		f.err = ""
		f.page, f.totalPages = 0, 0
		return
	}
	a.searched = q
	a.feed("search").items = nil
	a.loadFeed("search", 1)
	a.go_("search")
	a.scroll("search").Y = 0
}

// go_ shows a page.
func (a *app) go_(page string) {
	if a.page == "watch" && page != "watch" {
		a.tellPlayer("smovie.pause", nil) // as streaming apps do on leaving the player
	}
	if page != "watch" {
		a.backTo = page
	}
	if page == "settings" && a.page != "settings" {
		a.measureUsage()
	}
	a.page = page
	a.applyPageWindow()
}

// watchOf returns the history of the series, if it was played.
func (a *app) watchOf(id string) (watched, bool) {
	for _, w := range a.history {
		if w.Series.ID == id {
			return w, true
		}
	}
	return watched{}, false
}

// lastEpisode is the episode index a series picks up at: where it was
// left, or the first again once it was watched to its end.
func (a *app) lastEpisode(id string) (int, bool) {
	w, ok := a.watchOf(id)
	if !ok || w.Finished {
		return 0, ok
	}
	return w.Episode, true
}

// --- playback ---

// open shows a series and plays it from where the user left it.
func (a *app) open(s hongguo.Series) { a.openAt(s, -1) }

// openAt shows a series and plays its episode index ep, or, for -1,
// where the user left it.
func (a *app) openAt(s hongguo.Series, ep int) {
	a.detailsOpen = false
	if a.page != "watch" {
		a.backTo = a.page
	}
	a.page = "watch"
	a.applyPageWindow()
	a.player.Focus() // the player takes the keys, as streaming apps' do
	if a.series != nil && a.series.ID == s.ID {
		if ep >= 0 && a.detail != nil && ep != a.current {
			a.play(min(ep, len(a.detail.VIDs)-1))
		}
		return
	}
	start := ep
	if start < 0 {
		start, _ = a.lastEpisode(s.ID)
	}
	a.series = &s
	a.detail, a.detailErr = nil, ""
	a.seriesTab, a.descOpen, a.panelSeasons = false, false, false
	a.drawerInit = false // a new series re-decides the drawer default
	a.current, a.job = -1, nil
	a.epRange = start / epBlock
	a.tellPlayer("smovie.pause", nil)
	a.scroll("watch").Y = 0
	a.detailSeq++
	seq := a.detailSeq
	a.episodes(s, func(d *hongguo.Detail, err error) {
		if seq != a.detailSeq {
			return
		}
		if err != nil {
			a.detailErr = err.Error()
			return
		}
		a.detail = d
		a.play(min(start, len(d.VIDs)-1))
	})
}

// episodes loads the episodes of a series, once, and gives them to done
// on the main thread.
func (a *app) episodes(s hongguo.Series, done func(*hongguo.Detail, error)) {
	if d, ok := a.episodeCache[s.ID]; ok {
		done(d, nil)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		d, err := hongguo.Episodes(ctx, s.ID)
		a.win.Update(func() {
			if err == nil {
				if d.Intro == "" {
					d.Intro = s.Intro
				}
				if len(d.Tags) == 0 {
					d.Tags = s.Tags
				}
				if d.Cover == "" {
					d.Cover = s.Cover
				}
				a.episodeCache[s.ID] = d
			}
			done(d, err)
		})
	}()
}

// mediaKey is the key of vid's media at the quality chosen: the highest
// there is when that is no higher than the choice.
func (a *app) mediaKey(vid string) string {
	px := a.quality
	if q := a.lib.knownQualities(vid); len(q) > 0 && px >= q[0] {
		px = 0
	}
	return mediaKey(vid, px)
}

func (a *app) play(index int) { a.playAt(index, -1) }

// playAt plays the episode index from start seconds, or, for -1, where
// the user left it.
func (a *app) playAt(index int, start float64) {
	if a.detail == nil || index < 0 || index >= len(a.detail.VIDs) {
		return
	}
	a.current = index
	a.epRange = index / epBlock
	vid := a.detail.VIDs[index]
	key := a.mediaKey(vid)
	if start < 0 {
		start = a.resumeAt(index)
	}
	a.history = recordWatch(a.history, a.detail.Series, index, len(a.detail.VIDs))
	saveHistory(append([]watched(nil), a.history...))
	j := a.lib.ensure(key)
	a.job = j
	info := a.episode(index, start)
	a.lib.setPlaying(key)
	a.server.setCurrent(info)
	a.tellPlayer("smovie.load", info)
	a.playSeq++
	seq := a.playSeq
	go func() {
		<-j.done
		a.win.Update(func() {
			if seq != a.playSeq || j.err != nil {
				return
			}
			// Prefetch the next episode so continuous play does not wait,
			// and have the player open it.
			next := index + 1
			if a.detail == nil || next >= len(a.detail.VIDs) {
				return
			}
			n := a.lib.ensure(a.mediaKey(a.detail.VIDs[next]))
			go func() {
				<-n.done
				a.win.Update(func() {
					if seq == a.playSeq && n.err == nil && a.detail != nil {
						info := a.episode(next, a.resumeAt(next))
						a.tellPlayer("smovie.preroll", info)
					}
				})
			}()
		})
	}()
}

// resumeAt is where the user left the episode index.
func (a *app) resumeAt(index int) float64 {
	if w, ok := a.watchOf(a.detail.ID); ok && !w.Finished {
		return w.resumeAt(index)
	}
	return 0
}

// episode tells the player about the episode index, to play from start.
func (a *app) episode(index int, start float64) episodeInfo {
	vid := a.detail.VIDs[index]
	return episodeInfo{VID: vid, Key: a.mediaKey(vid), SeriesID: a.detail.ID, Ep: index + 1, Total: len(a.detail.VIDs), Title: a.detail.Title, Poster: a.detail.Cover, Start: start, HoldLock: a.holdLock, AutoNext: a.autoNext, HasNextSeason: a.hasNextSeason(), Quality: a.quality}
}

// tellPlayer calls a function of the player page with a JSON argument.
// A page still loading misses it, and reads the episode from /current.
func (a *app) tellPlayer(fn string, arg any) {
	if a.player == nil {
		return // not made yet, or in tests
	}
	data, _ := json.Marshal(arg)
	page := a.player.Page()
	go func() { _, _ = page.Eval(fmt.Sprintf("window.smovie && %s(%s)", fn, data)) }()
}

// step plays the episode before (-1) or after (+1) vid, when vid still
// plays: from the player's buttons and when an episode ends.
func (a *app) step(vid string, delta int, ended bool) {
	a.win.Update(func() {
		if !a.isCurrent(vid) || (ended && !a.autoNext) {
			return
		}
		next := a.current + delta
		if next < 0 || next >= len(a.detail.VIDs) {
			// Past the end of the season: go on to the next season's
			// first episode, when there is one. The ended event only
			// arrives when auto-play is on (the page gates it); the
			// next button goes on either way. The last season's last
			// episode stops, as before.
			if delta > 0 {
				if s, ok := a.nextSeason(); ok {
					a.openAt(s, 0)
				}
			}
			return
		}
		a.play(next)
	})
}

// setQuality plays vid, which plays at pos, at the quality px from now on.
func (a *app) setQuality(vid string, px int, pos float64) {
	a.win.Update(func() {
		a.quality = px
		a.syncSettings()
		if a.isCurrent(vid) && a.mediaKey(vid) != a.server.currentKey() {
			a.playAt(a.current, pos)
		}
	})
}

func (a *app) retry(vid string) {
	a.win.Update(func() {
		if a.isCurrent(vid) {
			a.play(a.current)
		}
	})
}

func (a *app) progress(vid string, pos, dur float64, ended bool) {
	a.win.Update(func() {
		if a.isCurrent(vid) && recordProgress(a.history, a.detail.ID, a.current, pos, dur, ended) {
			saveHistory(append([]watched(nil), a.history...))
		}
	})
}

// forget takes a series out of the history, offering to put it back.
func (a *app) forget(c *ui.Context, id string) {
	list, w, at := removeWatch(a.history, id)
	if at < 0 {
		return
	}
	a.history = list
	saveHistory(append([]watched(nil), a.history...))
	c.ToastAction("已从观看记录中移除《"+w.Series.Title+"》", "撤销", func() {
		a.history = restoreWatch(a.history, w, at)
		saveHistory(append([]watched(nil), a.history...))
	})
}

// forgetAll empties the history.
func (a *app) forgetAll() {
	a.history = nil
	saveHistory(nil)
}

// hostFullScreen is whether the app, rather than the web view, puts the
// player in full screen, which leaves room for the episode's panel beside
// it. WebView2 (Windows) and WebKitGTK only fill the web view with a
// page's full screen, which stays at its size in the window, so there it
// always does. WKWebView (macOS) shows a page's full screen in a window of
// its own, which stays the way unless the experimental setting is on.
func (a *app) hostFullScreen() bool { return runtime.GOOS != "darwin" || a.panelFull }

// fullScreen is the player page's request: "on", "off" or "toggle", or
// "panel" to open or close the panel beside it. "off" closes the panel
// first, as Escape does.
func (a *app) fullScreen(to string) {
	a.win.Update(func() {
		if !a.hostFullScreen() {
			return
		}
		switch to {
		case "on":
			a.setPlayerFull(true)
		case "off":
			if a.fullPanel {
				a.setFullPanel(false)
			} else {
				a.setPlayerFull(false)
			}
		case "toggle":
			a.setPlayerFull(!a.playerFull)
		case "panel":
			a.setFullPanel(!a.fullPanel)
		}
	})
}

// compact is the player page's request for compact (standalone-player)
// mode: "on", "off" or "toggle".
func (a *app) compact(to string) {
	if a.win == nil {
		return
	}
	a.win.Update(func() {
		switch to {
		case "on":
			a.setCompactMode(true)
		case "off":
			a.setCompactMode(false)
		case "toggle":
			a.setCompactMode(!a.compactMode)
		}
	})
}

// chrome is the player page reporting whether its controls are
// showing, so the compact title bar's buttons follow the bottom
// bar's show/hide.
func (a *app) chrome(on bool) {
	if a.win == nil {
		return
	}
	a.win.Update(func() {
		if a.chromeVisible != on {
			a.chromeVisible = on
			if !on {
				a.chromeHiddenAt = time.Now()
			}
			a.win.Invalidate()
		}
	})
}

// clear is the player page's request for 清屏： "on", "off" or
// "toggle". On, the watch page shows only the picture; off brings the
// top strip and the drawer back. The player page hides its own bar
// and danmaku itself, and drives the exit too (a click on the picture
// or Escape), so this only keeps the Go side in step with it.
func (a *app) clear(to string) {
	if a.win == nil {
		return
	}
	a.win.Update(func() {
		switch to {
		case "on":
			a.setClearScreen(true)
		case "off":
			a.setClearScreen(false)
		case "toggle":
			a.setClearScreen(!a.clearScreen)
		}
		a.win.Invalidate()
	})
}

// setClearScreen leaves or enters 清屏， keeping the player page in
// step. It runs on the main thread: the player page calls it through
// clear(), the app's own Escape key through watchPage. The window
// never changes size — 清屏 only hides the chrome, it does not
// re-fit.
func (a *app) setClearScreen(on bool) {
	if on == a.clearScreen {
		return
	}
	a.clearScreen = on
	a.tellPlayer("smovie.clear", on)
}

// pageWindowAction is what entering the current page does to the
// window, decided by pageWindowRules. Compact mode never passes
// through here — it owns the window itself. Pure, so it is
// unit-testable; applyPageWindow carries it out.
type pageWindowAction struct {
	resizable      bool // the watch page is resizable, the library is not
	enforceLibrary bool // a library page: fixed 1280×820
}

func pageWindowRules(cur string) pageWindowAction {
	return pageWindowAction{resizable: cur == "watch", enforceLibrary: cur != "watch"}
}

// libraryBounds is the fixed library window: 1280×820, centred on
// the window's current position — the centre stays where it was,
// only the size is forced.
func libraryBounds(b mygo.Rectangle) mygo.Rectangle {
	cx, cy := b.X+b.Width/2, b.Y+b.Height/2
	return mygo.Rectangle{X: cx - libraryWidth/2, Y: cy - libraryHeight/2, Width: libraryWidth, Height: libraryHeight}
}

// applyPageWindow enforces the per-page window rules for the
// current page: the library page is fixed at 1280×820 and
// non-resizable, so resizing the watch page never changes it; the
// watch page is resizable and enters at the current window size —
// coming from the fixed library page that is 1280×820 — and no
// size is remembered anywhere for it, so every entry is the
// original size and the user drags it bigger if he wants. Compact
// mode owns the window itself and is never touched here. A
// maximized, fullscreen or minimized window keeps its state — no
// size is forced there (the resizable flag still follows the page,
// so un-maximizing lands on the right rules; the OnUnmaximize
// hook re-applies them then).
func (a *app) applyPageWindow() {
	if a.win == nil || a.compactMode {
		return
	}
	act := pageWindowRules(a.page)
	windowed := !a.win.IsMaximized() && !a.win.IsFullScreen() && !a.win.IsMinimized()
	a.win.SetResizable(act.resizable)
	if !windowed {
		return
	}
	if act.enforceLibrary {
		a.win.SetBounds(libraryBounds(a.win.Bounds()))
	}
}

// openDrawerTab is the player page's request to open the drawer on a tab:
// "episodes", "info", "comments" or "rec" — the 评论/选集 chips in the
// bottom bar. Asking for the tab it already shows closes it, as the
// drawer's own toggle does.
func (a *app) openDrawerTab(tab string) {
	if a.win == nil {
		return
	}
	if a.compactMode {
		// Compact mode has no watch drawer: the bottom 选集 chip
		// toggles the compact side episode panel instead; the other
		// tabs have no UI here (the 评论 chip is hidden in compact
		// mode), so they do nothing. The watch drawer's state is
		// left alone — it is still there when compact mode exits.
		// In full screen over compact mode the compact panel is
		// not drawn and widening the window would fight the
		// fullscreen bounds, so 选集 toggles the fullscreen panel
		// beside the player instead.
		if tab == "episodes" {
			a.win.Update(func() {
				if a.playerFull {
					a.setFullPanel(!a.fullPanel)
					a.win.Invalidate()
					return
				}
				if !a.compactEpisodes {
					a.panelSeasons = false
				}
				a.setCompactEpisodes(!a.compactEpisodes)
				a.win.Invalidate()
			})
		}
		return
	}
	a.win.Update(func() {
		var t int
		switch tab {
		case "comments":
			t = drawerComments
		case "info":
			t = drawerInfo
		case "rec":
			t = drawerRecommended
		default:
			t = drawerEpisodes
		}
		if a.drawerOpen && a.drawerTab == t {
			a.drawerOpen = false
		} else {
			a.drawerOpen = true
			a.drawerTab = t
		}
		a.win.Invalidate()
	})
}

// setFullPanel opens or closes the panel beside the player in full screen.
func (a *app) setFullPanel(on bool) {
	if on && !a.playerFull || on == a.fullPanel {
		return
	}
	a.fullPanel = on
	a.tellPlayer("smovie.panel", on)
	a.win.Invalidate()
}

// setPlayerFull shows the player alone over the whole screen, or leaves
// that. It runs on the main thread. Compact mode stays on underneath:
// full screen is only the window filling the screen, so leaving it
// lands back in the compact window at the size the user dragged it
// to, not on the watch page. The view draws fullPlayer while
// playerFull is set, whichever mode is underneath.
func (a *app) setPlayerFull(on bool) {
	if on == a.playerFull || on && a.page != "watch" {
		return
	}
	a.playerFull = on
	a.setFullPanel(false)
	a.tellPlayer("smovie.fullScreen", on)
	if on {
		a.windowedBefore = !a.win.IsFullScreen()
		if a.windowedBefore {
			a.win.SetFullScreen(true)
		}
	} else {
		if a.windowedBefore {
			a.win.SetFullScreen(false)
		}
		// The <video>'s own full screen button put the page in full screen.
		a.tellPlayer("smovie.exitFullScreen", nil)
	}
	a.win.Invalidate()
}

func (a *app) meta(vid string, w, h int) {
	a.win.Update(func() {
		a.aspects[vid] = float32(w) / float32(h)
		if a.compactMode {
			// A new episode's shape re-fits the compact window.
			a.fitCompactToVideo()
		}
	})
}

func (a *app) isCurrent(vid string) bool {
	return a.detail != nil && a.current >= 0 && a.current < len(a.detail.VIDs) && a.detail.VIDs[a.current] == vid
}

// onReady, when set, runs once the window and the player exist.
var onReady func(*app)

func main() {
	// First run after the rename: move the old "smovie" user dirs to
	// "ZeroPlayer" before anything reads them, so settings, history
	// and caches survive.
	migrateLegacyDirs()
	// The danmaku API hands each anonymous identity its own subset: keep one.
	hongguo.DanmakuIdentityFile = filepath.Join(configDir(), "danmaku-device.json")
	hongguo.SDITokenFile = filepath.Join(configDir(), "sdi-tokens.json")
	var a *app
	hongguo.InitProtocol(hongguo.ProtocolOptions{
		CacheDir:   configDir(),
		AppVersion: mygo.App.Version(),
		OnUpdate: func(st hongguo.ProtocolStatus) {
			if a != nil && a.win != nil {
				a.win.Update(func() {
					a.protocolStatus = st
					if a.pendingProtocol != nil && a.pendingProtocol.Version == st.Version {
						a.pendingProtocol = nil
					}
				})
			}
		},
	})
	a = newApp()
	srv, err := startMediaServer(a.lib, playerEvents{step: a.step, retry: a.retry, meta: a.meta, progress: a.progress, fullScreen: a.fullScreen, quality: a.setQuality, compact: a.compact, clear: a.clear, drawer: a.openDrawerTab, chrome: a.chrome})
	if err != nil {
		log.Fatal(err)
	}
	a.server = srv
	srv.hostFS.Store(a.hostFullScreen())
	a.useUpdates()
	// The app uses a fixed dark streaming UI; lock the native appearance to dark
	// so Windows title bars/borders, menus, and embedded web views match it even
	// when the OS is in light mode.
	mygo.Theme.SetSource(mygo.ThemeDark)
	mygo.App.WhenReady(func() {
		a.win = mygo.NewWindow(mygo.WindowOptions{
			Title:             "ZeroPlayer",
			Width:             1280,
			Height:            820,
			MinWidth:          mainMinWidth,
			MinHeight:         mainMinHeight,
			StateKey:          "main",
			TitleBarStyle:     mygo.TitleBarHiddenInset,
			TitleBarHeight:    navHeight,
			HideWindowButtons: useCustomWindowControls(),
			BackgroundColor:   "#141414",
			Content:           ui.View(a.view),
		})
		win := a.win
		win.SetWindowButtonsTheme(mygo.ThemeDark)
		win.OnMaximize(func() { win.Invalidate() })
		win.OnUnmaximize(func() {
			// Un-maximizing lands on the page's rules: a library
			// page goes back to its fixed size (a maximized watch
			// page keeps the size it had).
			a.applyPageWindow()
			win.Invalidate()
		})
		win.OnEnterFullScreen(func() { win.Invalidate() })
		// In compact mode, a resize snaps the window back to the
		// video's aspect ratio, so it never letterboxes. The snap
		// waits for the drag to settle: snapping on every resize
		// event fights the drag and tears the video, worst from a
		// bottom corner, which only grows the content area. The
		// watch page remembers no size — every entry is the
		// original size — so a resize there is just the user's
		// drag; the library page is fixed and never records one.
		win.OnResize(func() {
			if a.compactMode {
				if a.compactResizing {
					// This resize is the one the snap asked for.
					a.compactResizing = false
					return
				}
				a.armCompactSnap()
				return
			}
		})
		// In compact mode, closing the window returns to the full UI
		// instead of quitting — the standalone page's close guard.
		win.OnClose(func(e *mygo.CloseEvent) {
			if a.compactMode {
				e.PreventDefault()
				a.setCompactMode(false)
				return
			}
		})
		// The app opens on the library page, at its fixed size,
		// whatever the saved window state holds — it may be a
		// watch-page size from the last session (or a kill, which
		// runs no close hook). See applyPageWindow.
		a.applyPageWindow()
		// Leaving full screen by the system's means, such as F11, leaves the player's too.
		win.OnLeaveFullScreen(func() {
			win.Update(func() {
				a.setPlayerFull(false)
				win.Invalidate()
			})
		})
		a.images = newImageCache(win.Invalidate)
		a.player, err = a.win.NewWebView(mygo.WebViewOptions{
			BackgroundColor: "#000000",
			Page: mygo.PageOptions{
				Autoplay:         mygo.AutoplayAllow,
				PictureInPicture: true,
			},
		})
		if err != nil {
			log.Fatal(err)
		}
		_ = a.player.Page().LoadURL(a.server.playerURL())
		for _, cat := range hongguo.Categories {
			a.ensureFeed(cat.Slug)
		}
		a.watchUpdates()
		a.checkForUpdateOnLaunch()
		a.checkForProtocolUpdateOnLaunch()
		// HEVC Video Extension: without it the picture is black while
		// the sound plays. It installs in the background; startup never
		// waits for it.
		go a.ensureHEVC()
		if onReady != nil {
			onReady(a)
		}
		a.win.Invalidate()
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
