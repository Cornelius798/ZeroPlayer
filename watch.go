package main

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"

	"smovie/internal/hongguo"
)

const epBlock = 50 // episodes per range of the list

// watchPage shows the player sized to the episode's shape: a landscape
// video gets the width of the page with the series and its episodes
// below, a portrait one stands at the left with them beside it.
// playerKeys are the player's keys the app passes on while its own UI
// has the keyboard, as the web view has it only once clicked.
var playerKeys = []struct {
	mods ui.Modifiers
	key  ui.Key
	name string
}{
	{0, ui.KeySpace, " "}, {0, ui.KeyLeft, "ArrowLeft"}, {0, ui.KeyRight, "ArrowRight"},
	{0, ui.KeyUp, "ArrowUp"}, {0, ui.KeyDown, "ArrowDown"}, {0, ui.KeyM, "m"}, {0, ui.KeyF, "f"}, {0, ui.KeyD, "d"},
	{0, ui.KeyBracketLeft, "["}, {0, ui.KeyBracketRight, "]"}, {0, ui.KeyMinus, "-"}, {0, ui.KeyEqual, "="},
	{ui.Shift, ui.KeyLeft, "Shift+ArrowLeft"}, {ui.Shift, ui.KeyRight, "Shift+ArrowRight"},
}

// The watch page is MyDouyin's Hongguo player shell: the video fills a
// stage on the left, a rounded drawer on the right holds the episodes,
// the synopsis, the comments and the series to watch next, and a slim
// top strip holds the back button, the title, search and the window
// controls. The drawer always sits beside the video when open, at any
// window width — it never covers it; the stage shrinks to make room
// instead, so the whole picture stays visible, just smaller. The window
// never changes size on this page: entering it leaves the window as it
// is, and leaving it does the same. The video itself is the same web-view player page as
// before; its bottom bar is MyDouyin's — play, prev/next episode, time,
// danmaku, 清屏， quality (the definition that plays), speed, volume,
// compact mode, full screen, 评论， 选集 — with items giving way in
// priority order as the stage narrows. 清屏 leaves only the picture, as
// MyDouyin's setClear does. Compact mode, full screen and the episode
// prefetch behind it are unchanged.
const (
	shellTopStripH  = 56   // MyDouyin's top bar height
	shellDrawerW    = 340  // MyDouyin's drawer width
	shellDrawerMinW = 1060 // MyDouyin's width at which the drawer opens by default
	shellGap        = 16
	shellPad        = 16
)

// drawerTab is which tab the drawer shows.
const (
	drawerEpisodes    = iota // 选集
	drawerInfo               // 简介
	drawerComments           // 评论
	drawerRecommended        // 推荐
)

func (a *app) watchPage(c *ui.Context) {
	s := a.series
	if s == nil {
		return
	}
	if !a.detailsOpen {
		for _, k := range playerKeys {
			if c.Shortcut(k.mods, k.key) {
				a.tellPlayer("smovie.key", k.name)
				// The page takes the keys from now on: a held key's repeats and
				// its release, which hold → at 2x, reach it only there.
				a.player.Focus()
			}
		}
	}
	if a.detail != nil {
		s = &a.detail.Series
	}
	w, h := c.Size()
	// Escape leaves 清屏 first, while the app's own UI has the
	// keyboard; the player page does the same once it has it.
	if a.clearScreen && c.Shortcut(0, ui.KeyEscape) {
		a.setClearScreen(false)
	}
	// 清屏： only the picture, as MyDouyin's setClear — no top strip,
	// no drawer. The player page hides its own bar and danmaku; a
	// click on the picture or Escape brings it all back.
	if a.clearScreen {
		ui.Box(c).Fill().Background(rgba(0, 0, 0, 255)).Children(func() {
			ui.WebView(c, a.player).Width(w).Height(h).Background(rgba(0, 0, 0, 255)).
				Children(func() { a.playerOverlay(c) })
		})
		return
	}
	// The drawer opens by default on a wide window, once per series.
	if !a.drawerInit {
		a.drawerOpen = w >= shellDrawerMinW
		a.drawerInit = true
	}
	// The drawer always sits beside the video when open — never over
	// it, at any window width. The stage shrinks to make room, so the
	// video gets smaller while the drawer is open and grows back when
	// it closes; that is the price of no auto-fit, and the whole
	// picture stays visible instead of covered.
	beside := a.drawerOpen
	stageW := w - 2*shellPad
	if beside {
		stageW -= shellDrawerW + shellGap
	}
	stageH := h - shellTopStripH - shellPad
	if stageW < 200 {
		stageW = 200
	}
	if stageH < 200 {
		stageH = 200
	}
	ui.Box(c).Fill().Background(colorBG).Children(func() {
		ui.Column(c).Width(w).Height(h).Padding(0, shellPad, shellPad, shellPad).Children(func() {
			a.watchTopStrip(c, *s, w)
			ui.Row(c).Width(w - 2*shellPad).Height(stageH).Gap(shellGap).Children(func() {
				// The stage: the video fills it, black behind it.
				ui.Box(c.Key("stage")).Width(stageW).Height(stageH).Radius(12).Clip().Background(rgba(0, 0, 0, 255)).Children(func() {
					ui.WebView(c, a.player).Width(stageW).Height(stageH).Background(rgba(0, 0, 0, 255)).
						Children(func() { a.playerOverlay(c) })
				})
				if beside {
					a.watchDrawer(c, shellDrawerW, stageH)
				}
			})
		})
	})
}

// watchTopStrip is the slim strip over the stage: the back button, the
// episode's title, search, and the window controls — MyDouyin's player
// top bar. There is no fit-video button and no auto-fit: the window
// never changes size on this page. The 选集 toggle is gone — the
// bottom bar's 选集 chip opens the same drawer.
func (a *app) watchTopStrip(c *ui.Context, s hongguo.Series, w float32) {
	bar := c.TitleBar()
	strip := ui.Row(c).Width(w-2*shellPad).Height(shellTopStripH).AlignItems(ui.Center).Gap(12).
		Padding(0, bar.Right+12, 0, bar.Left+12).DragWindow()
	strip.Children(func() {
		back := ui.ButtonBase(c.Key("back")).Size(32, 32).Radius(16).Center().Label("返回").Tooltip("返回")
		back.Background(withAlpha(colorWhite, uint8(22+24*b2f(back.Hovered()))))
		back.Children(func() { ui.Icon(c, iconBack).Size(18, 18).TextColor(colorWhite) })
		if back.Clicked() {
			a.go_(a.backTo)
		}
		ui.Text(c, a.episodeTitle(s)).Grow(1).MinWidth(0).FontSize(15).FontWeight(700).SingleLine()
		search := ui.ButtonBase(c.Key("search")).Size(32, 32).Radius(16).Center().Label("搜索").Tooltip("搜索")
		search.Background(withAlpha(colorWhite, uint8(22+24*b2f(search.Hovered()))))
		search.Children(func() { ui.Icon(c, iconSearch).Size(18, 18).TextColor(colorWhite) })
		if search.Clicked() {
			a.go_("search")
		}
		if a.showsCustomWindowControls() {
			a.navWindowControls(c)
		}
	})
}

// watchDrawer is the right drawer beside the stage — MyDouyin's Hongguo
// player drawer: the series' title and the episode that plays, the
// tabs 选集/简介/评论/推荐， and the tab's body.
func (a *app) watchDrawer(c *ui.Context, width, height float32) {
	s := a.series
	if s == nil {
		return
	}
	inner := width - 24
	// Header (~36) + meta line (~16) + tab row (40) + gaps and padding.
	bodyH := height - 128
	if bodyH < 160 {
		bodyH = 160
	}
	ui.Column(c.Key("watch-drawer")).Width(width).Height(height).Shrink(0).Radius(12).Clip().
		Background(colorCard).Border(1, rgba(255, 255, 255, 34)).Padding(12).Gap(8).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Gap(8).Children(func() {
			ui.Column(c).Grow(1).MinWidth(0).Children(func() {
				ui.Text(c, s.Title).FontSize(15).FontWeight(700).SingleLine()
			})
			a.listPill(c, *s)
			x := ui.ButtonBase(c.Key("drawer-close")).Size(28, 28).Shrink(0).Radius(14).Center().Label("关闭").Tooltip("关闭")
			x.Background(withAlpha(colorWhite, uint8(30*b2f(x.Hovered()))))
			x.Children(func() { ui.Icon(c, iconClose).Size(16, 16).TextColor(colorWhite) })
			if x.Clicked() {
				a.drawerOpen = false
			}
		})
		if a.detail != nil && a.current >= 0 {
			ui.Textf(c, "正在播放第 %d 集 · 共 %d 集", a.current+1, len(a.detail.VIDs)).FontSize(12).TextColor(colorMuted)
		}
		ui.Row(c).Gap(4).Height(40).AlignItems(ui.Center).Children(func() {
			for i, label := range []string{"选集", "简介", "评论", "推荐"} {
				tab := ui.ButtonBase(c.Key("dtab"+label)).Padding(8, 12).Radius(8).Label(label)
				active := a.drawerTab == i
				if active {
					tab.Background(rgba(255, 255, 255, 26))
				} else {
					tab.Background(withAlpha(colorWhite, uint8(12*b2f(tab.Hovered()))))
				}
				tab.Children(func() {
					ui.Text(c, label).FontSize(14).FontWeight(700).
						TextColor(map[bool]ui.Color{true: colorWhite, false: colorMuted}[active])
				})
				if tab.Clicked() {
					a.drawerTab = i
				}
			}
		})
		switch a.drawerTab {
		case drawerEpisodes:
			gridH := bodyH - 116
			if gridH < 160 {
				gridH = 160
			}
			a.episodePanel(c, *s, inner, gridH)
		case drawerInfo:
			ui.Scroll(c.Key("drawer-info")).Width(inner).Height(bodyH).Children(func() {
				a.description(c, *s)
			})
		case drawerComments:
			ui.Scroll(c.Key("drawer-comments")).Width(inner).Height(bodyH).Children(func() {
				a.comments(c, *s)
			})
		case drawerRecommended:
			ui.Scroll(c.Key("drawer-rec")).Width(inner).Height(bodyH).Children(func() {
				a.recommended(c, *s, inner)
			})
		}
	})
}

// fullPanelWidth is the panel beside the player in full screen, as
// video sites open one from the title over their player.
const fullPanelWidth = 448

// fullPlayer is the player alone, filling the window in full screen, and
// beside it, once its title over the player is clicked, a panel with the
// episode, its series and the episodes to change to. Escape closes the
// panel, then leaves; F leaves, as the page's keys do once it has the
// keyboard.
func (a *app) fullPlayer(c *ui.Context) {
	if c.Shortcut(0, ui.KeyEscape) && a.fullPanel {
		a.setFullPanel(false)
	} else if c.Shortcut(0, ui.KeyEscape) || c.Shortcut(0, ui.KeyF) {
		a.setPlayerFull(false)
		return
	}
	for _, k := range playerKeys {
		if k.key != ui.KeyF && c.Shortcut(k.mods, k.key) {
			a.tellPlayer("smovie.key", k.name)
			a.player.Focus()
		}
	}
	_, h := c.Size()
	ui.Row(c).Fill().Background(rgba(0, 0, 0, 255)).Children(func() {
		ui.WebView(c, a.player).Grow(1).MinWidth(0).Height(h).Background(rgba(0, 0, 0, 255))
		// The panel slides in from the right, pushing the picture to the
		// middle of what is left; its content keeps its width meanwhile.
		box := ui.Box(c.Key("full-panel")).Height(h).Shrink(0).Clip().Background(colorBG)
		w := box.Animate("w", map[bool]float32{true: fullPanelWidth, false: 0}[a.fullPanel], 220*time.Millisecond)
		box.Width(w)
		if w < 1 {
			return
		}
		box.Children(func() { a.fullPanelContent(c, h) })
	})
}

// fullPanelContent is the episode's title and series, as on the watch
// page, over the episodes and the series' seasons.
func (a *app) fullPanelContent(c *ui.Context, h float32) {
	s := a.series
	if a.detail != nil {
		s = &a.detail.Series
	}
	if s == nil {
		return
	}
	const pad = 20
	inner := float32(fullPanelWidth - 2*16 - 2*pad)
	ui.Column(c).Absolute().Left(0).Top(0).Width(fullPanelWidth).Height(h).Padding(16).Children(func() {
		ui.Column(c).Grow(1).MinHeight(0).Radius(16).Clip().Border(1, rgba(255, 255, 255, 34)).Background(rgba(255, 255, 255, 8)).Children(func() {
			ui.Scroll(c.Key("full-panel-scroll")).Grow(1).MinHeight(0).Children(func() {
				ui.Column(c).Padding(pad).Gap(16).Children(func() {
					ui.Row(c).Gap(12).AlignItems(ui.Start).Children(func() {
						ui.Text(c, a.episodeTitle(*s)).Grow(1).MinWidth(0).FontSize(22).FontWeight(700).LineHeight(1.3).MaxLines(3).Selectable()
						x := ui.ButtonBase(c.Key("full-panel-close")).Size(36, 36).Shrink(0).Radius(18).Center().Label("关闭")
						x.Background(rgba(255, 255, 255, 30*b2f(x.Hovered())))
						x.Children(func() { ui.Icon(c, iconClose).Size(22, 22).TextColor(colorWhite) })
						if x.Clicked() {
							a.setFullPanel(false)
						}
					})
					a.seriesLine(c, *s, inner-40-12-12-120)
					// The grid takes the height the title, the series and the
					// panel's head and ranges leave.
					a.episodePanel(c, *s, inner, h-400)
				})
			})
		})
	})
}

func (a *app) episodeTile(c *ui.Context, i int, width float32) {
	cur := i == a.current
	ep := ui.ButtonBase(c.Key(i)).Size(width, 40).Radius(6).Center().Label(fmt.Sprintf("第 %d 集", i+1))
	hover := ep.Hovered()
	switch {
	case cur:
		ep.Background(colorRed)
	case hover:
		ep.Background(rgba(255, 255, 255, 46)).Border(1, withAlpha(colorWhite, 120))
	default:
		ep.Background(rgba(255, 255, 255, 20))
	}
	ep.Children(func() {
		if cur && a.job != nil && a.job.Playable() {
			ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
				equalizer(c)
				ui.Textf(c, "%d", i+1).FontSize(14).FontWeight(700)
			})
		} else {
			if cur {
				c.After(250 * time.Millisecond) // until the episode is ready
			}
			ui.Textf(c, "%d", i+1).FontSize(14).FontWeight(map[bool]int{true: 700, false: 500}[cur]).
				TextColor(map[bool]ui.Color{true: colorWhite, false: rgba(220, 220, 220, 255)}[cur || hover])
		}
	})
	if ep.Clicked() && !cur {
		// Picking from the compact panel plays in compact mode:
		// the panel closes and the window shrinks back, so the
		// video is alone again. Picking from the watch page or
		// the full-screen panel leaves those lists open, as before.
		if a.compactEpisodes {
			a.setCompactEpisodes(false)
		}
		a.play(i)
	}
}

// equalizer is three bars bouncing, marking the episode that plays.
func equalizer(c *ui.Context) {
	ui.Row(c).Gap(2).AlignItems(ui.End).Height(12).Children(func() {
		for b := range 3 {
			bar := ui.Box(c.Key(fmt.Sprint("eq", b))).Width(2).Radius(1).Background(colorWhite)
			p := bar.Loop("eq", time.Duration(500+b*170)*time.Millisecond, ui.EaseInOut)
			if p > 0.5 {
				p = 1 - p
			}
			bar.Height(3 + 18*p)
		}
	})
}

// playerOverlay covers the web view until the series' episodes are known;
// from then on the player page shows its own progress.
func (a *app) playerOverlay(c *ui.Context) {
	if a.detail != nil {
		return
	}
	white := rgba(255, 255, 255, 235)
	ui.Box(c).Absolute().Left(0).Right(0).Top(0).Bottom(0).Radius(12).Clip().Background(rgba(0, 0, 0, 255)).Children(func() {
		if a.series != nil {
			if pic := a.images.Get(c, a.series.Cover, imgSmall, true); pic.Img != nil {
				ui.Image(c, pic.Img).Fill().Fit(ui.Cover).Blur(24).Opacity(0.35)
			}
		}
		ui.Column(c).Absolute().Left(0).Right(0).Top(0).Bottom(0).Center().Gap(12).Padding(28).Children(func() {
			if a.detailErr != "" {
				ui.Text(c, a.detailErr).TextColor(white).TextAlign(ui.Center)
				return
			}
			ui.Spinner(c).TextColor(white).FontSize(26)
			ui.Text(c, "正在加载剧集…").TextColor(rgba(255, 255, 255, 150)).FontSize(13)
		})
	})
}
