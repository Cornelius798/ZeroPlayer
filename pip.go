package main

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// Picture in picture, the standard small-window pattern: the episode
// playing in a floating window of its own — always on top, dragged and
// resized like any window, with only play/pause and close. It plays the
// same episode from where the main player was, and follows the series:
// when the app plays another episode, the PiP window loads it too.
// The main player parks while it plays (paused, and it does not start
// the next episode on its own), so there is never two of the same
// sound. Closing the small window hands the episode back to the main
// player, from where it was. The main window itself is never touched:
// its size, layout and controls stay exactly as they are.

// pipView is the PiP window's content: the player alone, filling it.
func (a *app) pipView(c *ui.Context) {
	if a.pipPlayer == nil {
		return
	}
	c.SetTheme(a.theme)
	c.Root().Background(rgba(0, 0, 0, 255))
	ui.WebView(c, a.pipPlayer).Fill().Background(rgba(0, 0, 0, 255))
}

// openPip opens the floating window with the episode playing, from pos
// seconds. When it is already open, it comes to the front instead.
func (a *app) openPip(pos float64) {
	if a.pipWin != nil {
		a.pipWin.Focus()
		return
	}
	if a.detail == nil || a.current < 0 || a.server == nil {
		return
	}
	// The drama is vertical, so the small window is portrait.
	w := mygo.NewWindow(mygo.WindowOptions{
		Title:           "ZeroPlayer - 画中画",
		Width:           360,
		Height:          640,
		MinWidth:        240,
		MinHeight:       320,
		StateKey:        "pip",
		AlwaysOnTop:     true,
		BackgroundColor: "#000000",
		Content:         ui.View(a.pipView),
	})
	a.pipWin = w
	w.OnClosed(func() {
		// The window's own X, with no report from the page: hand the
		// episode back from the last position the app recorded, so
		// the main player is never left parked.
		if a.pipWin != nil && a.win != nil {
			a.resumeMainFromPip()
		}
		a.pipWin, a.pipPlayer = nil, nil
	})
	pv, err := w.NewWebView(mygo.WebViewOptions{
		BackgroundColor: "#000000",
		Page: mygo.PageOptions{
			Autoplay:         mygo.AutoplayAllow,
			PictureInPicture: true,
		},
	})
	if err != nil {
		a.pipWin = nil
		w.Close()
		return
	}
	a.pipPlayer = pv
	url := a.server.playerURL() + "?pip=1&start=" + strconv.FormatFloat(pos, 'f', 1, 64)
	_ = pv.Page().LoadURL(url)
	w.Invalidate()
	// Park the main player: it stays where it is, paused, until the
	// small window closes.
	a.tellPlayer("smovie.setPipMode", true)
}

// closePipAndResume closes the floating window and hands the episode
// back to the main player, from pos seconds in the small window.
func (a *app) closePipAndResume(pos float64) {
	if a.win != nil {
		a.tellPlayer("smovie.resumeFromPip", pos)
	}
	if w := a.pipWin; w != nil {
		a.pipWin, a.pipPlayer = nil, nil
		w.Close()
	}
}

// resumeMainFromPip hands the episode back to the main player from the
// last position the app recorded, when the small window closed without
// reporting where it was.
func (a *app) resumeMainFromPip() {
	if a.win == nil || a.current < 0 {
		return
	}
	a.tellPlayer("smovie.resumeFromPip", a.resumeAt(a.current))
}

// tellPip calls a function of the PiP window's player page, when it is
// open.
func (a *app) tellPip(fn string, arg any) {
	if a.pipPlayer == nil {
		return
	}
	data, _ := json.Marshal(arg)
	page := a.pipPlayer.Page()
	go func() { _, _ = page.Eval(fmt.Sprintf("window.smovie && %s(%s)", fn, data)) }()
}
