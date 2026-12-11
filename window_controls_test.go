package main

import (
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestNavBarReservesRightTitleBarInset(t *testing.T) {
	orig := useCustomWindowControls
	useCustomWindowControls = func() bool { return false }
	t.Cleanup(func() { useCustomWindowControls = orig })

	a := newTestUIApp(t)
	tt := ui.NewTester(func(c *ui.Context) {
		c.SetTheme(a.theme)
		ui.Box(c).Fill().Children(func() {
			a.navBar(c, 0)
		})
	}, 1280, 820)
	const rightControlsWidth = 138
	tt.SetTitleBar(ui.TitleBar{Height: navHeight, Right: rightControlsWidth})
	tt.Frame()

	gearRect, ok := tt.Find("设置")
	if !ok {
		t.Fatal("settings button missing")
	}
	if gearRect.X+gearRect.W > 1280-rightControlsWidth {
		t.Fatalf("settings button overlaps right titlebar controls: gear=%+v rightStart=%d", gearRect, 1280-rightControlsWidth)
	}
	if _, ok := tt.Find("最小化"); ok {
		t.Fatal("custom window controls should not render when disabled")
	}
}

func TestNavBarWindowsCustomControlsLayoutAndActions(t *testing.T) {
	orig := useCustomWindowControls
	useCustomWindowControls = func() bool { return true }
	t.Cleanup(func() { useCustomWindowControls = orig })

	a := newTestUIApp(t)
	var maximized, fullScreen bool
	var minClicks, maxClicks, closeClicks int
	a.winCtl = &windowControls{
		isMaximized:    func() bool { return maximized },
		isFullScreen:   func() bool { return fullScreen },
		minimize:       func() { minClicks++ },
		toggleMaximize: func() { maxClicks++; maximized = !maximized },
		close:          func() { closeClicks++ },
	}

	tt := ui.NewTester(func(c *ui.Context) {
		c.SetTheme(a.theme)
		ui.Box(c).Fill().Children(func() {
			a.navBar(c, 0)
		})
	}, 900, 600)
	tt.Frame()

	gearRect, ok := tt.Find("设置")
	if !ok {
		t.Fatal("settings button missing")
	}
	minRect, ok := tt.Find("最小化")
	if !ok {
		t.Fatal("minimize button missing")
	}
	maxRect, ok := tt.Find("最大化")
	if !ok {
		t.Fatal("maximize button missing")
	}
	closeRect, ok := tt.Find("关闭窗口")
	if !ok {
		t.Fatal("close button missing")
	}

	if gearRect.X+gearRect.W >= minRect.X {
		t.Fatalf("settings button overlaps minimize button: gear=%+v min=%+v", gearRect, minRect)
	}
	if !(minRect.X+minRect.W <= maxRect.X && maxRect.X+maxRect.W <= closeRect.X) {
		t.Fatalf("window control buttons overlap or out of order: min=%+v max=%+v close=%+v", minRect, maxRect, closeRect)
	}
	// The round close button sits 7px from the right edge (not flush): the
	// 32px circle is centred on the old 46px caption button's centre, so
	// all three buttons keep the repo version's positions.
	if closeRect.X+closeRect.W != 900-7 || closeRect.W != 32 || closeRect.H != 32 || closeRect.Y != (navHeight-32)/2 {
		t.Fatalf("close button should be a 32x32 round button 7px from the right, centered in the nav bar: got %+v", closeRect)
	}

	if err := tt.Click("最小化"); err != nil {
		t.Fatalf("click minimize: %v", err)
	}
	if err := tt.Click("最大化"); err != nil {
		t.Fatalf("click maximize: %v", err)
	}
	tt.Frame()
	if minClicks != 1 || maxClicks != 1 || !maximized {
		t.Fatalf("unexpected clicks/state: min=%d max=%d maximized=%v", minClicks, maxClicks, maximized)
	}
	if _, ok := tt.Find("还原"); !ok {
		t.Fatal("restore button label should show while maximized")
	}

	if err := tt.Click("关闭窗口"); err != nil {
		t.Fatalf("click close: %v", err)
	}
	if closeClicks != 1 {
		t.Fatalf("expected 1 close click, got %d", closeClicks)
	}

	// Fullscreen hides custom window controls.
	fullScreen = true
	tt.Frame()
	if _, ok := tt.Find("最小化"); ok {
		t.Fatal("window controls should hide in fullscreen")
	}
	if _, ok := tt.Find("关闭窗口"); ok {
		t.Fatal("close button should hide in fullscreen")
	}
}

// The compact title bar's window controls are small round buttons like
// its back button (32×32), the same style as the shared nav controls.
// The top-left 选集 button is gone — the bottom bar's 选集 chip opens
// the same panel.
func TestCompactTitleBarRoundWindowControls(t *testing.T) {
	orig := useCustomWindowControls
	useCustomWindowControls = func() bool { return true }
	t.Cleanup(func() { useCustomWindowControls = orig })

	a := newTestUIApp(t)
	a.compactMode = true
	a.chromeVisible = true // the controls are showing, as after a pointer move
	var minClicks, maxClicks, closeClicks int
	maximized := false
	a.winCtl = &windowControls{
		isMaximized:    func() bool { return maximized },
		isFullScreen:   func() bool { return false },
		minimize:       func() { minClicks++ },
		toggleMaximize: func() { maxClicks++; maximized = !maximized },
		close:          func() { closeClicks++ },
	}

	tt := ui.NewTester(func(c *ui.Context) {
		c.SetTheme(a.theme)
		ui.Box(c).Fill().Children(func() {
			a.compactTitleBar(c)
		})
	}, 900, 600)
	tt.SetTitleBar(ui.TitleBar{Height: navHeight, Right: 0})
	tt.Frame()

	for _, label := range []string{"最小化", "最大化", "关闭窗口"} {
		rect, ok := tt.Find(label)
		if !ok {
			t.Fatalf("%s button missing", label)
		}
		if rect.W != 32 || rect.H != 32 {
			t.Fatalf("%s button should be 32x32, got %+v", label, rect)
		}
	}
	if _, ok := tt.Find("选集"); ok {
		t.Fatal("top-left 选集 button should be gone — the bottom bar's chip opens the panel")
	}
	if _, ok := tt.Find("返回主界面"); ok {
		t.Fatal("back button should be gone — the close button leaves compact mode")
	}
	minRect, _ := tt.Find("最小化")
	maxRect, _ := tt.Find("最大化")
	closeRect, _ := tt.Find("关闭窗口")
	if !(minRect.X+minRect.W <= maxRect.X && maxRect.X+maxRect.W <= closeRect.X) {
		t.Fatalf("window control buttons overlap or out of order: min=%+v max=%+v close=%+v", minRect, maxRect, closeRect)
	}

	if err := tt.Click("最小化"); err != nil {
		t.Fatalf("click minimize: %v", err)
	}
	if err := tt.Click("最大化"); err != nil {
		t.Fatalf("click maximize: %v", err)
	}
	tt.Frame()
	if minClicks != 1 || maxClicks != 1 || !maximized {
		t.Fatalf("unexpected clicks/state: min=%d max=%d maximized=%v", minClicks, maxClicks, maximized)
	}
	if _, ok := tt.Find("还原"); !ok {
		t.Fatal("restore button label should show while maximized")
	}

	if err := tt.Click("关闭窗口"); err != nil {
		t.Fatalf("click close: %v", err)
	}
	if closeClicks != 1 {
		t.Fatalf("expected 1 close click, got %d", closeClicks)
	}

	// When the player controls hide (pointer idle), the title bar's
	// buttons hide with the bottom bar.
	a.chromeVisible = false
	tt.Frame()
	for _, label := range []string{"返回主界面", "最小化", "还原", "关闭窗口"} {
		if _, ok := tt.Find(label); ok {
			t.Fatalf("%s button should hide with the player controls", label)
		}
	}
}
