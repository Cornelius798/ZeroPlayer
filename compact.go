package main

import (
	"math"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// Compact mode is the standalone playback page: the main window shows
// only the player, the video fills the window, the window follows the
// video's aspect ratio and floats on top, and leaving it returns to
// the full UI. It replaces the separate picture-in-picture window:
// there is one window, switched between the full interface and the
// player alone, so the episode never has to move between players and
// there is never two of the same sound. The effect targets the
// Electron app's standalone playback page: click play and the video
// fills the whole window, the window follows the video's shape, and
// closing the window returns to the main interface instead of
// quitting.

// compactDefaultAspect is the aspect (width over height) of a vertical
// drama, used until the video reports its real size.
const compactDefaultAspect = 9.0 / 16.0

// compactMinContentHeight is the smallest content height the snap asks
// for, so a wide video never squeezes the window below its minimum.
const compactMinContentHeight = 320

// compactMinContentWidth is the smallest content width the snap asks for,
// matching the window's minimum width.
const compactMinContentWidth = 240

// compactShortSide is the short side of the compact window when it
// opens, so a 9:16 drama opens portrait and a 16:9 video landscape,
// both filling the window.
const compactShortSide = 420

// compactSnapSettle is how long the compact window waits with no
// further resize before snapping to the video's aspect ratio. A live
// drag fires resizes rapidly; snapping on every one fights the drag
// and tears the video, worst from a bottom corner, which only grows
// the content area. The snap waits for the drag to settle instead.
const compactSnapSettle = 120 * time.Millisecond

// compactMaxEntryWidth and compactMaxEntryHeight cap the compact
// window on entry, so an extreme aspect never opens a window bigger
// than the screen is likely to hold.
const (
	compactMaxEntryWidth  = 1200
	compactMaxEntryHeight = 900
)

// compactSnapSize is the content size a compact window needs so a video
// of the given aspect (width over height) fills it exactly, for a
// content size. It anchors on the width: a portrait video keeps it
// and sets the height, while a landscape video grows the width when
// the height would fall below the minimum — so a wide video never
// letterboxes. Zero size when the inputs are unusable.
func compactSnapSize(contentW, contentH int, aspect float64) (int, int) {
	if contentW <= 0 || contentH <= 0 || aspect <= 0 {
		return 0, 0
	}
	w := contentW
	if w < compactMinContentWidth {
		w = compactMinContentWidth
	}
	h := int(math.Round(float64(w) / aspect))
	if h < compactMinContentHeight {
		h = compactMinContentHeight
		w = int(math.Round(float64(compactMinContentHeight) * aspect))
	}
	return w, h
}

// compactSnapNeeded reports whether the current content size is far
// enough from the target that snapping would be visible: more than
// 4px in either dimension, so the snap never fights the user's drag
// over rounding.
func compactSnapNeeded(curW, curH, targetW, targetH int) bool {
	if targetW <= 0 || targetH <= 0 {
		return false
	}
	if d := curW - targetW; d > 4 || d < -4 {
		return true
	}
	if d := curH - targetH; d > 4 || d < -4 {
		return true
	}
	return false
}

// compactEntrySize is the content size the compact window opens at for
// a video aspect: the short side is compactShortSide. Zero when the
// aspect is unusable.
func compactEntrySize(aspect float64) (int, int) {
	if aspect <= 0 {
		return 0, 0
	}
	var w, h int
	if aspect <= 1 {
		w = compactShortSide
		h = int(math.Round(float64(w) / aspect))
	} else {
		h = compactShortSide
		w = int(math.Round(float64(h) * aspect))
	}
	if h > compactMaxEntryHeight {
		h = compactMaxEntryHeight
		w = int(math.Round(float64(h) * aspect))
	}
	if w > compactMaxEntryWidth {
		w = compactMaxEntryWidth
		h = int(math.Round(float64(w) / aspect))
	}
	if w < compactMinContentWidth {
		w = compactMinContentWidth
	}
	if h < compactMinContentHeight {
		h = compactMinContentHeight
	}
	return w, h
}

// compactAspect is the width over the height of the episode that
// plays, for the compact window. It mirrors aspect but defaults to
// the vertical-drama shape when the video has not reported its size
// yet, since this app plays vertical dramas; the snap corrects it
// once the size arrives.
func (a *app) compactAspect() float64 {
	if a.detail != nil && a.current >= 0 && a.current < len(a.detail.VIDs) {
		vid := a.detail.VIDs[a.current]
		if r, ok := a.aspects[vid]; ok && r > 0 {
			return float64(r)
		}
		if w, h := a.lib.size(a.mediaKey(vid)); w > 0 && h > 0 {
			return float64(w) / float64(h)
		}
		// Episodes of a series share a shape: use another's.
		for _, v := range a.detail.VIDs {
			if r, ok := a.aspects[v]; ok && r > 0 {
				return float64(r)
			}
		}
	}
	return compactDefaultAspect
}

// setCompactMode shows only the player in the main window — the
// standalone playback page — or leaves that and restores the window
// it came from. Entering saves the window's bounds and always-on-top
// state (a fullscreen or maximized window has no windowed bounds to
// save, so those are left unsaved) and opens the window sized to the
// video, centered where it was, floating on top. Leaving restores the
// bounds and the always-on-top state. It runs on the main thread.
func (a *app) setCompactMode(on bool) {
	if on == a.compactMode || a.win == nil {
		return
	}
	if on && (a.player == nil || a.page != "watch" || a.detail == nil || a.current < 0) {
		return // nothing playing to watch compactly
	}
	if on && a.playerFull {
		a.setPlayerFull(false)
	}
	if on {
		// The compact window opens centered where the main window was.
		var cx, cy int
		if b := a.win.Bounds(); b.Width > 0 && b.Height > 0 {
			cx, cy = b.X+b.Width/2, b.Y+b.Height/2
		}
		a.compactSavedOnTop = a.win.IsAlwaysOnTop()
		if !a.win.IsFullScreen() && !a.win.IsMaximized() && !a.win.IsMinimized() {
			a.compactSavedBounds = a.win.Bounds()
			a.compactSaved = true
		} else {
			a.compactSaved = false
			if a.win.IsMaximized() {
				a.win.ToggleMaximize()
			}
		}
		a.win.SetMinimumSize(compactMinContentWidth, compactMinContentHeight)
		a.win.SetAlwaysOnTop(true)
		a.compactMode = true
		w, h := compactEntrySize(a.compactAspect())
		if w > 0 && h > 0 {
			a.compactResizing = true
			a.win.SetBounds(mygo.Rectangle{X: cx - w/2, Y: cy - h/2, Width: w, Height: h})
		}
		a.tellPlayer("smovie.compact", true)
	} else {
		a.compactMode = false
		if a.compactSnapTimer != nil {
			a.compactSnapTimer.Stop()
		}
		a.win.SetAlwaysOnTop(a.compactSavedOnTop)
		a.win.SetMinimumSize(mainMinWidth, mainMinHeight)
		if a.compactSaved {
			a.win.SetBounds(a.compactSavedBounds)
			a.compactSaved = false
		} else {
			// No window to go back to (it was maximized or
			// fullscreen): reopen at the default size, centered
			// where the compact window was.
			var cx, cy int
			if b := a.win.Bounds(); b.Width > 0 && b.Height > 0 {
				cx, cy = b.X+b.Width/2, b.Y+b.Height/2
			}
			a.compactResizing = true
			a.win.SetBounds(mygo.Rectangle{X: cx - 1280/2, Y: cy - 820/2, Width: 1280, Height: 820})
		}
		a.tellPlayer("smovie.compact", false)
	}
	a.win.Invalidate()
}

// fitCompactToVideo resizes the compact window's content so its size
// matches the video's aspect ratio, leaving no black bars for any
// video — portrait or landscape. It is a no-op when compact mode is
// off, the window is maximized, fullscreen or minimized, or it
// already fits.
func (a *app) fitCompactToVideo() {
	if a.win == nil || !a.compactMode {
		return
	}
	if a.win.IsMaximized() || a.win.IsFullScreen() || a.win.IsMinimized() {
		return
	}
	w, h := a.win.ContentSize()
	if w <= 0 || h <= 0 {
		return
	}
	targetW, targetH := compactSnapSize(w, h, a.compactAspect())
	if targetW <= 0 || targetH <= 0 || !compactSnapNeeded(w, h, targetW, targetH) {
		return
	}
	a.compactResizing = true
	a.win.SetContentSize(targetW, targetH)
}

// armCompactSnap schedules the aspect snap for once the resize
// settles. Each resize re-arms the timer, so a live drag never snaps
// mid-drag: the snap runs once, after the user has let go.
func (a *app) armCompactSnap() {
	a.compactSnapGen++
	gen := a.compactSnapGen
	if a.compactSnapTimer != nil {
		a.compactSnapTimer.Stop()
	}
	a.compactSnapTimer = time.AfterFunc(compactSnapSettle, func() {
		if a.win == nil {
			return
		}
		a.win.Update(func() { a.compactSnapNow(gen) })
	})
}

// compactSnapNow runs the debounced aspect snap for resize
// generation gen: only when no newer resize arrived since the timer
// was armed, so a stale timer never snaps over a newer drag.
func (a *app) compactSnapNow(gen int) {
	if gen != a.compactSnapGen {
		return
	}
	a.fitCompactToVideo()
}

// compactPlayer is the player alone, filling the main window in
// compact mode, with a slim title bar floating over it: the drag
// handle, a back button, and the window controls. Escape, P or the
// back button leaves compact mode; the video keeps click-to-play,
// and the window's own close button does the same through the close
// guard.
func (a *app) compactPlayer(c *ui.Context) {
	if c.Shortcut(0, ui.KeyEscape) || c.Shortcut(0, ui.KeyP) {
		a.setCompactMode(false)
		return
	}
	for _, k := range playerKeys {
		if k.key != ui.KeyF && c.Shortcut(k.mods, k.key) {
			a.tellPlayer("smovie.key", k.name)
			a.player.Focus()
		}
	}
	_, h := c.Size()
	ui.Box(c).Fill().Background(rgba(0, 0, 0, 255)).Children(func() {
		ui.Row(c).Fill().Children(func() {
			ui.WebView(c, a.player).Grow(1).MinWidth(0).Height(h).Background(rgba(0, 0, 0, 255))
		})
		a.compactTitleBar(c)
	})
}

// compactTitleBar is the slim title bar floating over the player in
// compact mode: the drag handle, a back button, and the window
// controls. The video beneath keeps click-to-play; only this strip
// drags the window.
func (a *app) compactTitleBar(c *ui.Context) {
	bar := c.TitleBar()
	t := ui.Row(c).Absolute().Top(0).Left(0).Right(0).Height(navHeight).AlignItems(ui.Center).
		Padding(0, bar.Right+12, 0, bar.Left+12).DragWindow()
	t.LinearGradient(ui.LinearGradient{Angle: 180, From: rgba(10, 10, 10, 160), To: rgba(10, 10, 10, 0)})
	t.Children(func() {
		back := ui.ButtonBase(c.Key("compact-back")).Size(32, 32).Radius(16).Center().Label("返回主界面").Tooltip("返回主界面")
		back.Background(withAlpha(colorWhite, uint8(30*b2f(back.Hovered()))))
		back.Children(func() { ui.Icon(c, iconBack).Size(18, 18).TextColor(colorWhite) })
		if back.Clicked() {
			a.setCompactMode(false)
		}
		// Episode selection lives on the watch page, so this leaves
		// compact mode and shows it there: picking an episode plays
		// it, and the panel opens on the episode list, not the series
		// tab.
		eps := ui.ButtonBase(c.Key("compact-episodes")).Size(32, 32).Radius(16).Center().Label("选集").Tooltip("选集")
		eps.Background(withAlpha(colorWhite, uint8(30*b2f(eps.Hovered()))))
		eps.Children(func() { ui.Icon(c, iconFilm).Size(18, 18).TextColor(colorWhite) })
		if eps.Clicked() {
			a.panelSeasons = false
			a.setCompactMode(false)
		}
		ui.Spacer(c)
		if a.showsCustomWindowControls() {
			a.navWindowControls(c)
		}
	})
}
