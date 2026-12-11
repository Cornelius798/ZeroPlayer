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
	if !on && a.playerFull {
		// Full screen over compact mode: leaving compact first
		// leaves full screen, landing back in the compact window
		// at its dragged size; a second leave exits compact.
		// Restoring the saved bounds under a fullscreen window
		// would lose that size.
		a.setPlayerFull(false)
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
		a.compactEpisodes = false
		a.compactPanelW = 0
		a.compactMode = true
		// The title bar's buttons start shown, then follow the
		// player controls: wake the page so its idle timer hides
		// them with the bottom bar even if the pointer never moves
		// (compact entered by the P key).
		a.chromeVisible = true
		a.topSegment = -1
		a.tellPlayer("smovie.wake", nil)
		w, h := compactEntrySize(a.compactAspect())
		if w > 0 && h > 0 {
			a.compactResizing = true
			a.win.SetBounds(mygo.Rectangle{X: cx - w/2, Y: cy - h/2, Width: w, Height: h})
		}
		a.tellPlayer("smovie.compact", true)
	} else {
		a.compactMode = false
		a.compactEpisodes = false
		a.compactPanelW = 0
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

// compactTargetContentSize is the content size a compact window
// needs for a video of videoW x videoH at aspect, with a panel
// panelW wide beside it: the video part snaps to its aspect ratio
// and the panel adds its width on top, so opening the panel never
// squeezes the video. Zero when the video size or aspect is
// unusable.
func compactTargetContentSize(videoW, videoH int, aspect float64, panelW int) (int, int) {
	w, h := compactSnapSize(videoW, videoH, aspect)
	if w <= 0 || h <= 0 {
		return 0, 0
	}
	return w + panelW, h
}

// fitCompactToVideo resizes the compact window's content so its size
// matches the video's aspect ratio, leaving no black bars for any
// video — portrait or landscape. With the episode panel open, the
// content is the video plus the panel's width: the video part keeps
// its aspect and the panel never covers it. It is a no-op when
// compact mode is off, the window is maximized, fullscreen or
// minimized, or it already fits.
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
	panelW := int(a.compactPanelW)
	targetW, targetH := compactTargetContentSize(w-panelW, h, a.compactAspect(), panelW)
	if targetW <= 0 || targetH <= 0 || !compactSnapNeeded(w, h, targetW, targetH) {
		return
	}
	a.compactResizing = true
	a.win.SetContentSize(targetW, targetH)
}

// setCompactEpisodes opens or closes the episode panel beside the
// player in compact mode. Opening widens the window by the panel's
// width, keeping its center, so the video keeps its exact size and
// the panel never covers it; closing shrinks the window back the
// same way. It runs on the main thread, and is a no-op when the
// panel is already in that state, there is no window, or compact
// mode is off.
func (a *app) setCompactEpisodes(on bool) {
	if on == a.compactEpisodes || a.win == nil || !a.compactMode {
		return
	}
	b := a.win.Bounds()
	if b.Width <= 0 || b.Height <= 0 {
		// No bounds to widen from: open or close the panel
		// without resizing; the aspect snap repairs the size
		// on the next resize.
		a.compactEpisodes = on
		if on {
			a.compactPanelW = compactEpisodePanelWidth(float32(b.Width))
		} else {
			a.compactPanelW = 0
		}
		a.win.Invalidate()
		return
	}
	if on {
		panelW := int(compactEpisodePanelWidth(float32(b.Width)))
		a.compactPanelW = float32(panelW)
		a.compactEpisodes = true
		a.win.SetMinimumSize(compactMinContentWidth+panelW, compactMinContentHeight)
		a.compactResizing = true
		a.win.SetBounds(mygo.Rectangle{X: b.X - panelW/2, Y: b.Y, Width: b.Width + panelW, Height: b.Height})
	} else {
		panelW := int(a.compactPanelW)
		a.compactPanelW = 0
		a.compactEpisodes = false
		a.win.SetMinimumSize(compactMinContentWidth, compactMinContentHeight)
		if panelW > 0 {
			a.compactResizing = true
			a.win.SetBounds(mygo.Rectangle{X: b.X + panelW/2, Y: b.Y, Width: b.Width - panelW, Height: b.Height})
		}
	}
	a.win.Invalidate()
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

// compactEpisodePanelWidth is how wide the episode panel beside
// the player in compact mode is for a video width: the window
// widens by this much when the panel opens, so the video keeps
// its size. It caps at 360, and stays usable on a narrow video.
// Zero video width falls back to the cap.
func compactEpisodePanelWidth(windowW float32) float32 {
	if windowW <= 0 {
		return 360
	}
	w := windowW - 48
	if w > 360 {
		w = 360
	}
	if w < 200 {
		w = windowW - 16
		if w < 160 {
			w = 160
		}
	}
	return w
}

// compactPlayer is the player alone, filling the main window in
// compact mode, with a slim title bar floating over it: the drag
// handle, a back button, and the window controls. Escape, P or the
// back button closes the episode panel first when it is open, and
// only then leaves compact mode; the video keeps click-to-play,
// and the window's own close button does the same through the close
// guard.
func (a *app) compactPlayer(c *ui.Context) {
	if c.Shortcut(0, ui.KeyEscape) || c.Shortcut(0, ui.KeyP) {
		if a.compactEpisodes {
			a.setCompactEpisodes(false)
			return
		}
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
			if a.compactEpisodes {
				a.compactEpisodePanel(c, h)
			}
		})
		a.compactTitleBar(c)
	})
}

// compactEpisodePanel is the episode list beside the player in
// compact mode: the same list as the watch page's, with its series
// tab, so picking an episode plays it without leaving compact
// mode. It sits beside the video, not over it — opening it widens
// the window by the panel's width, so the video keeps its exact
// size and nothing of the picture or the danmaku is covered. Its
// width is the one fixed when it opened (see compactPanelW). It
// is drawn before the title bar, so the title bar stays on top of
// it.
func (a *app) compactEpisodePanel(c *ui.Context, h float32) {
	s := a.series
	if a.detail != nil {
		s = &a.detail.Series
	}
	if s == nil {
		return
	}
	panelW := a.compactPanelW
	if panelW <= 0 {
		panelW = compactEpisodePanelWidth(0)
	}
	inner := panelW - 24
	gridH := h - 200
	if gridH < 160 {
		gridH = 160
	}
	ui.Column(c.Key("compact-episodes-panel")).Shrink(0).Width(panelW).Height(h).
		Background(colorBG).Border(1, rgba(255, 255, 255, 34)).
		Padding(navHeight+8, 12, 12, 12).Gap(8).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "选集").FontSize(16).FontWeight(700)
			ui.Spacer(c)
			x := ui.ButtonBase(c.Key("compact-episodes-close")).Size(32, 32).Radius(16).Center().Label("关闭选集").Tooltip("关闭选集")
			x.Background(withAlpha(colorWhite, uint8(30*b2f(x.Hovered()))))
			x.Children(func() { ui.Icon(c, iconClose).Size(18, 18).TextColor(colorWhite) })
			if x.Clicked() {
				a.setCompactEpisodes(false)
			}
		})
		a.episodePanel(c, *s, inner, gridH)
	})
}

// compactTitleBar is the slim title bar floating over the player in
// compact mode: the drag handle, what is playing at the top left,
// and the window controls at the top right — the close button
// leaves compact mode for the watch page, so there is no back
// button. The whole bar hides with the player page's bottom bar
// when the pointer idles (see chromeVisible), leaving only the
// picture. The video beneath keeps click-to-play; only this strip
// drags the window.
func (a *app) compactTitleBar(c *ui.Context) {
	if !a.chromeVisible {
		// Controls hidden: only the picture. The strip still spans
		// the top as the drag area, in segments so pointer
		// movement inside it wakes the chrome — the player page
		// never sees that movement, as the strip is the window's
		// own. A parked pointer stays in one segment and does not
		// wake it.
		seg := -1
		ui.Row(c).Absolute().Top(0).Left(0).Right(0).Height(navHeight).Children(func() {
			for i := range 32 {
				if ui.Box(c.Key(i)).Grow(1).Height(navHeight).DragWindow().Hovered() {
					seg = i
				}
			}
		})
		if seg >= 0 && seg != a.topSegment && time.Since(a.chromeHiddenAt) > 300*time.Millisecond {
			a.win.Update(func() {
				a.chromeVisible = true
				a.tellPlayer("smovie.wake", nil)
				a.win.Invalidate()
			})
		}
		a.topSegment = seg
		return
	}
	a.topSegment = -1
	bar := c.TitleBar()
	t := ui.Row(c.Key("compact-title-bar")).Absolute().Top(0).Left(0).Right(0).Height(navHeight).AlignItems(ui.Center).
		Padding(0, bar.Right+12, 0, bar.Left+12).DragWindow()
	// The pointer resting in the bar keeps the chrome up, as
	// resting on the bottom bar does in the player page.
	hovered := t.Hovered()
	if hovered && !a.topBarHovered {
		a.tellPlayer("smovie.wake", nil)
	}
	a.topBarHovered = hovered
	if hovered {
		a.keepChromeAlive()
	}
	t.LinearGradient(ui.LinearGradient{Angle: 180, From: rgba(10, 10, 10, 160), To: rgba(10, 10, 10, 0)})
	t.Children(func() {
		// What is playing, at the top left: display only — episode
		// selection stays with the bottom bar's 选集 chip.
		s := a.series
		if a.detail != nil {
			s = &a.detail.Series
		}
		if s != nil {
			ui.Text(c, a.episodeTitle(*s)).Grow(1).MinWidth(0).Margin(0, 12, 0, 0).
				FontSize(15).FontWeight(600).TextColor(colorWhite).MaxLines(1)
		} else {
			ui.Spacer(c)
		}
		// Episode selection stays inside compact mode, through the
		// bottom bar's 选集 chip (see openDrawerTab): it opens the
		// episode panel beside the player instead of leaving for
		// the watch page's list. Opening it shows the episode
		// list, not the series tab; picking an episode plays it in
		// compact mode and the panel closes. The old top-left
		// 选集 button is gone — it duplicated the chip.
		if a.showsCustomWindowControls() {
			a.compactWindowControls(c)
		}
	})
}

// keepChromeAlive wakes the player page every second while the
// pointer rests in the compact title bar, so its idle timer does
// not hide the chrome under the pointer. It stops when the
// pointer leaves, compact mode ends, or the chrome hides anyway.
func (a *app) keepChromeAlive() {
	if a.chromeKeepAlive || a.win == nil {
		return
	}
	a.chromeKeepAlive = true
	var tick func()
	tick = func() {
		time.AfterFunc(time.Second, func() {
			a.win.Update(func() {
				if a.topBarHovered && a.compactMode && a.chromeVisible {
					a.tellPlayer("smovie.wake", nil)
					tick()
				} else {
					a.chromeKeepAlive = false
				}
			})
		})
	}
	tick()
}

// compactWindowControls renders the minimize, maximize/restore and close
// buttons for the compact title bar, in the same small round style as its
// back button and as the shared navWindowControls (32×32, radius 16).
// Actions, tooltips and the maximize/restore label switching are identical
// to the shared controls. Compact mode only — the main nav and the watch
// top strip keep the shared controls.
func (a *app) compactWindowControls(c *ui.Context) {
	ctl := a.windowControls()
	maximized := ctl.isMaximized != nil && ctl.isMaximized()
	ui.Row(c.Key("compact-win-controls")).AlignItems(ui.Center).Shrink(0).Children(func() {
		ui.Box(c).Size(1, 18).Margin(0, 12, 0, 12).Background(rgba(255, 255, 255, 36))

		minBtn := ui.ButtonBase(c.Key("compact-win-minimize")).Size(32, 32).Radius(16).Center().Shrink(0).Label("最小化").Tooltip("最小化")
		compactWinControlBackground(minBtn, false)
		minBtn.Children(func() {
			ui.Icon(c, iconWinMinimize).Size(12, 12).TextColor(winControlForeground(minBtn))
		})
		if minBtn.Clicked() && ctl.minimize != nil {
			ctl.minimize()
		}

		maxLabel := "最大化"
		maxIcon := iconWinMaximize
		if maximized {
			maxLabel = "还原"
			maxIcon = iconWinRestore
		}
		maxBtn := ui.ButtonBase(c.Key("compact-win-maximize")).Size(32, 32).Radius(16).Center().Shrink(0).Label(maxLabel).Tooltip(maxLabel).MaximizeButton()
		compactWinControlBackground(maxBtn, false)
		maxBtn.Children(func() {
			ui.Icon(c, maxIcon).Size(12, 12).TextColor(winControlForeground(maxBtn))
		})
		if maxBtn.Clicked() && ctl.toggleMaximize != nil {
			ctl.toggleMaximize()
		}

		closeBtn := ui.ButtonBase(c.Key("compact-win-close")).Size(32, 32).Radius(16).Center().Shrink(0).Label("关闭窗口").Tooltip("关闭")
		compactWinControlBackground(closeBtn, true)
		closeBtn.Children(func() {
			ui.Icon(c, iconWinClose).Size(12, 12).TextColor(winControlForeground(closeBtn))
		})
		if closeBtn.Clicked() && ctl.close != nil {
			ctl.close()
		}
	})
}

// compactWinControlBackground is winControlBackground for the compact
// title bar's round buttons: the same white-alpha hover for minimize /
// maximize and the same red for close, painted on the 32×32 circle
// instead of the 46×64 caption rect.
func compactWinControlBackground(btn ui.Element, isClose bool) {
	switch {
	case isClose && btn.Pressed():
		btn.Background(rgba(196, 43, 28, 215))
	case isClose && btn.Hovered():
		btn.Background(rgba(196, 43, 28, 255))
	case btn.Pressed():
		btn.Background(rgba(255, 255, 255, 45))
	case btn.Hovered():
		btn.Background(rgba(255, 255, 255, 26))
	}
}
