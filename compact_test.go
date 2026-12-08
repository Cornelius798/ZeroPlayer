package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The player page asks the app to toggle compact mode.
func TestCompactEndpoint(t *testing.T) {
	var got string
	var called bool
	lib := &library{dir: t.TempDir(), jobs: map[string]*job{}, quals: map[string][]int{}}
	srv, err := startMediaServer(lib, playerEvents{compact: func(to string) { called = true; got = to }})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(srv.base+"/compact?to=toggle", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /compact: status %d, want 204", resp.StatusCode)
	}
	// The handler calls the event on the spot; give it a moment.
	deadline := time.Now().Add(2 * time.Second)
	for !called && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !called || got != "toggle" {
		t.Fatalf("compact event: called %v to %q, want true toggle", called, got)
	}
	// A bad value is ignored.
	called = false
	resp, err = http.Post(srv.base+"/compact?to=nope", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /compact bad: status %d, want 204", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if called {
		t.Fatalf("compact event called for a bad value, want ignored")
	}
}

// The player page carries the compact-mode button and toggle, and no
// picture-in-picture window is left. It also carries the next-episode
// button in the control bar, which works in compact mode: on Windows
// the floating side buttons are hidden by the custom controls, so
// without it compact mode has no way to go to the next episode.
func TestPlayerPageHasCompact(t *testing.T) {
	for _, want := range []string{`id="compact"`, `title="精简模式 (P)"`, `/compact?to=toggle`, `compactKey`, `compact: on =>`,
		`id="nextbtn"`, `>下一集</button>`, `$('nextbtn').onclick`, `$('nextbtn').hidden = !hasNext() || !isCompact`, `/step?v=`,
		// The next-episode button shows only in compact mode: the flag starts
		// off, and the compact handler sets it and re-runs the nav refresh.
		`let isCompact = false;`, `isCompact = !!on; refreshNav();`,
		// In compact mode the video covers the window so dragging shows no
		// black bars; the handler puts a compact class on the body, and the
		// frozen frame uses the same fit.
		`body.compact video{object-fit:cover}`, `document.body.classList.toggle('compact', !!on)`,
		`(isCompact ? Math.max : Math.min)(W / v.videoWidth, H / v.videoHeight)`} {
		if !strings.Contains(playerHTML, want) {
			t.Errorf("player page lacks %q", want)
		}
	}
	for _, gone := range []string{`id="pip"`, `id="pipbar"`, `id="pipplay"`, `id="pipclose"`, `body.pip`,
		`setPipMode`, `resumeFromPip`, `/pip?t=`, `/pip-close?t=`, `/pip-size?w=`, `pipMode`, `pipStart`,
		`--app-region:drag`, `--app-region:no-drag`, `sendBeacon`, `qp.get('pip')`} {
		if strings.Contains(playerHTML, gone) {
			t.Errorf("player page still has %q", gone)
		}
	}
}

// The compact window snaps its content size to the video's aspect
// ratio, so any video fills it exactly with no black bars — a 9:16
// drama and a 16:9 video alike.
func TestCompactSnapSize(t *testing.T) {
	cases := []struct {
		width, height int
		aspect        float64
		wantW, wantH  int
	}{
		{360, 640, 9.0 / 16.0, 360, 640},   // vertical drama at the default width
		{240, 427, 9.0 / 16.0, 240, 427},   // minimum width, still portrait
		{720, 1280, 9.0 / 16.0, 720, 1280}, // a wider drag keeps 9:16
		{360, 640, 16.0 / 9.0, 569, 320},   // a wide video grows the width instead of letterboxing
		{640, 360, 16.0 / 9.0, 640, 360},   // a wide video with room already fits
		{200, 400, 9.0 / 16.0, 240, 427},   // below the minimum width, clamped to it
		{360, 360, 1.0, 360, 360},          // square video
		{240, 240, 1.0, 320, 320},          // square at the minimum width grows to the minimum height
		{0, 640, 9.0 / 16.0, 0, 0},
		{360, 0, 9.0 / 16.0, 0, 0},
		{360, 640, 0, 0, 0},
		{360, 640, -1, 0, 0},
	}
	for _, c := range cases {
		if gotW, gotH := compactSnapSize(c.width, c.height, c.aspect); gotW != c.wantW || gotH != c.wantH {
			t.Errorf("compactSnapSize(%d, %d, %v) = %dx%d, want %dx%d", c.width, c.height, c.aspect, gotW, gotH, c.wantW, c.wantH)
		}
	}
}

// The snap only fires when the size is visibly off, so it never
// fights the user's drag over a few pixels of rounding.
func TestCompactSnapNeeded(t *testing.T) {
	cases := []struct {
		curW, curH, targetW, targetH int
		want                         bool
	}{
		{640, 640, 640, 640, false}, // exact
		{636, 640, 640, 640, false}, // width 4px off: invisible, leave it
		{635, 640, 640, 640, true},  // width 5px off: snap
		{640, 636, 640, 640, false}, // height 4px off: invisible, leave it
		{640, 635, 640, 640, true},  // height 5px off: snap
		{0, 0, 640, 640, true},
		{640, 640, 0, 0, false}, // no target, no snap
	}
	for _, c := range cases {
		if got := compactSnapNeeded(c.curW, c.curH, c.targetW, c.targetH); got != c.want {
			t.Errorf("compactSnapNeeded(%d, %d, %d, %d) = %v, want %v", c.curW, c.curH, c.targetW, c.targetH, got, c.want)
		}
	}
}

// The player page's next-episode button posts to /step, which steps
// the app to the next episode — the same path the episode list and
// the end-of-episode auto-play use, cross-season included.
func TestStepEndpoint(t *testing.T) {
	var gotVid string
	var gotDelta int
	var gotEnded bool
	var called bool
	lib := &library{dir: t.TempDir(), jobs: map[string]*job{}, quals: map[string][]int{}}
	srv, err := startMediaServer(lib, playerEvents{step: func(vid string, delta int, ended bool) { called = true; gotVid, gotDelta, gotEnded = vid, delta, ended }})
	if err != nil {
		t.Fatal(err)
	}
	waitStep := func() bool {
		deadline := time.Now().Add(2 * time.Second)
		for !called && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		return called
	}
	resp, err := http.Post(srv.base+"/step?v=123456789&to=next", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /step next: status %d, want 204", resp.StatusCode)
	}
	if !waitStep() || gotVid != "123456789" || gotDelta != 1 || gotEnded {
		t.Fatalf("step next: called %v vid %q delta %d ended %v, want true 123456789 1 false", called, gotVid, gotDelta, gotEnded)
	}
	// Previous episode: same endpoint, delta -1.
	called = false
	resp, err = http.Post(srv.base+"/step?v=123456789&to=prev", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !waitStep() || gotDelta != -1 {
		t.Fatalf("step prev: called %v delta %d, want true -1", called, gotDelta)
	}
	// A bad video id or direction is ignored.
	called = false
	resp, err = http.Post(srv.base+"/step?v=abc&to=next", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /step bad vid: status %d, want 204", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if called {
		t.Fatalf("step called for a bad video id, want ignored")
	}
}

// The debounced snap only runs for the generation it was armed for:
// a newer resize supersedes it, so a stale timer never snaps over a
// newer drag. It is a no-op without a window.
func TestCompactSnapNow(t *testing.T) {
	a := &app{}
	a.compactSnapGen = 3
	a.compactSnapNow(2) // stale generation: ignored
	a.compactSnapNow(3) // current: fit is a no-op without a window
}

// Arming the snap bumps the generation and arms a timer; re-arming
// supersedes the old timer.
func TestCompactSnapArm(t *testing.T) {
	a := &app{}
	a.armCompactSnap()
	if a.compactSnapGen != 1 {
		t.Fatalf("arm: gen %d, want 1", a.compactSnapGen)
	}
	if a.compactSnapTimer == nil {
		t.Fatal("arm: no timer")
	}
	a.armCompactSnap()
	if a.compactSnapGen != 2 {
		t.Fatalf("re-arm: gen %d, want 2", a.compactSnapGen)
	}
	a.compactSnapTimer.Stop()
}

// The episode panel inside compact mode stays in compact mode: it
// covers most of a portrait window and caps at 360 on a wide one,
// always leaving a sliver of the video showing.
func TestCompactEpisodePanelWidth(t *testing.T) {
	cases := []struct {
		windowW float32
		want    float32
	}{
		{420, 360}, // portrait compact window: capped
		{747, 360}, // landscape compact window: capped
		{300, 252}, // narrower window: window minus 48
		{240, 224}, // minimum-ish window: still leaves video showing
		{0, 360},   // unknown width: the cap
	}
	for _, c := range cases {
		if got := compactEpisodePanelWidth(c.windowW); got != c.want {
			t.Errorf("compactEpisodePanelWidth(%v) = %v, want %v", c.windowW, got, c.want)
		}
	}
}

// With the episode panel open, the compact window's target size is
// the video snapped to its aspect ratio plus the panel's width: the
// panel never squeezes the video.
func TestCompactTargetContentSize(t *testing.T) {
	cases := []struct {
		videoW, videoH int
		aspect         float64
		panelW         int
		wantW, wantH   int
	}{
		{420, 747, 9.0 / 16.0, 360, 780, 747},  // portrait video plus panel
		{747, 420, 16.0 / 9.0, 360, 1107, 420}, // landscape video plus panel
		{420, 747, 9.0 / 16.0, 0, 420, 747},    // panel closed: unchanged
		{360, 640, 9.0 / 16.0, 360, 720, 640},  // narrower video plus panel
		{0, 640, 9.0 / 16.0, 360, 0, 0},
		{420, 747, 0, 360, 0, 0},
	}
	for _, c := range cases {
		if gotW, gotH := compactTargetContentSize(c.videoW, c.videoH, c.aspect, c.panelW); gotW != c.wantW || gotH != c.wantH {
			t.Errorf("compactTargetContentSize(%d, %d, %v, %d) = %dx%d, want %dx%d", c.videoW, c.videoH, c.aspect, c.panelW, gotW, gotH, c.wantW, c.wantH)
		}
	}
}

// The compact window opens at a sensible size for the video's shape:
// the short side is compactShortSide, portrait or landscape alike.
func TestCompactEntrySize(t *testing.T) {
	cases := []struct {
		aspect       float64
		wantW, wantH int
	}{
		{9.0 / 16.0, 420, 747}, // vertical drama opens portrait
		{16.0 / 9.0, 747, 420}, // a wide video opens landscape
		{1.0, 420, 420},        // square video
		{0, 0, 0},
		{-1, 0, 0},
	}
	for _, c := range cases {
		if gotW, gotH := compactEntrySize(c.aspect); gotW != c.wantW || gotH != c.wantH {
			t.Errorf("compactEntrySize(%v) = %dx%d, want %dx%d", c.aspect, gotW, gotH, c.wantW, c.wantH)
		}
	}
}
