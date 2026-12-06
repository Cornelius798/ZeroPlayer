package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hevcStub stands in for PowerShell and the App Installer.
type hevcStub struct {
	userInstalled     bool // current-user Get-AppxPackage finds it
	allUsersInstalled bool // AllUsers Get-AppxPackage finds it
	installErr        error
	opened            []string
	scripts           []string
}

func (s *hevcStub) run(script string, _ time.Duration) (string, error) {
	s.scripts = append(s.scripts, script)
	switch {
	case strings.Contains(script, "Add-AppxPackage"):
		if s.installErr != nil {
			return "", s.installErr
		}
		s.userInstalled = true // the install took: the recheck finds it
		return "", nil
	case strings.Contains(script, "Get-AppxPackage"):
		if strings.Contains(script, "-AllUsers") {
			if s.allUsersInstalled {
				return "Microsoft.HEVCVideoExtension_2.1.8.0_x64__8wekyb3d8bbwe", nil
			}
			return "", nil
		}
		if s.userInstalled {
			return "Microsoft.HEVCVideoExtension_2.1.8.0_x64__8wekyb3d8bbwe", nil
		}
		return "", nil
	}
	return "", nil
}

func (s *hevcStub) open(path string) error {
	s.opened = append(s.opened, path)
	return nil
}

// testInstaller builds an installer on the stub, with a real .appx when
// appx is true.
func testInstaller(t *testing.T, stub *hevcStub, appx bool) *hevcInstaller {
	t.Helper()
	appxPath := filepath.Join(t.TempDir(), "missing.appx")
	if appx {
		appxPath = filepath.Join(t.TempDir(), hevcAppxFile)
		if err := os.WriteFile(appxPath, []byte("fake appx"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &hevcInstaller{
		platform: "windows",
		runPS:    stub.run,
		appxPath: func() string { return appxPath },
		openAppx: stub.open,
	}
}

// Already installed (current user): the install is skipped.
func TestHEVCAlreadyInstalled(t *testing.T) {
	stub := &hevcStub{userInstalled: true}
	h := testInstaller(t, stub, true)
	res := h.ensure(false)
	if !res.Installed || !res.AlreadyInstalled || res.InstalledNow || res.OpenedInstaller {
		t.Errorf("already installed: %+v", res)
	}
	if len(stub.opened) != 0 {
		t.Errorf("installer must not open: %v", stub.opened)
	}
	for _, s := range stub.scripts {
		if strings.Contains(s, "Add-AppxPackage") {
			t.Error("must not install when already installed")
		}
	}
}

// Admin-installed: the AllUsers check finds it.
func TestHEVCInstalledAllUsers(t *testing.T) {
	stub := &hevcStub{allUsersInstalled: true}
	h := testInstaller(t, stub, true)
	res := h.ensure(false)
	if !res.Installed || !res.AlreadyInstalled {
		t.Errorf("AllUsers installed: %+v", res)
	}
	for _, s := range stub.scripts {
		if strings.Contains(s, "Add-AppxPackage") {
			t.Error("must not install when AllUsers has it")
		}
	}
}

// Missing: installs silently and reports it needs a restart.
func TestHEVCInstallsSilently(t *testing.T) {
	stub := &hevcStub{}
	h := testInstaller(t, stub, true)
	res := h.ensure(false)
	if !res.Installed || !res.InstalledNow || !res.NeedsRestart || res.OpenedInstaller {
		t.Errorf("silent install: %+v", res)
	}
	if len(stub.opened) != 0 {
		t.Errorf("installer must not open after a silent install: %v", stub.opened)
	}
}

// Silent install fails: the App Installer opens once, then never again.
func TestHEVCOpensInstallerOnce(t *testing.T) {
	stub := &hevcStub{installErr: errors.New("deployment failed")}
	h := testInstaller(t, stub, true)
	res := h.ensure(false)
	if res.Installed || !res.OpenedInstaller || res.Error == "" {
		t.Errorf("first failure: %+v", res)
	}
	if len(stub.opened) != 1 {
		t.Errorf("installer must open once: %v", stub.opened)
	}
	stub2 := &hevcStub{installErr: errors.New("deployment failed")}
	h2 := testInstaller(t, stub2, true)
	res2 := h2.ensure(true) // already prompted
	if res2.OpenedInstaller || !res2.AlreadyPrompted {
		t.Errorf("second failure must not reopen: %+v", res2)
	}
	if len(stub2.opened) != 0 {
		t.Errorf("installer must not open again: %v", stub2.opened)
	}
}

// Missing .appx: never throws, never opens the installer, never blocks.
func TestHEVCMissingAppx(t *testing.T) {
	stub := &hevcStub{}
	h := testInstaller(t, stub, false)
	res := h.ensure(false)
	if res.Installed || res.OpenedInstaller || res.Error == "" {
		t.Errorf("missing appx: %+v", res)
	}
	if len(stub.opened) != 0 {
		t.Errorf("installer must not open without an appx: %v", stub.opened)
	}
}

// Non-Windows is a no-op: PowerShell never runs.
func TestHEVCNonWindows(t *testing.T) {
	stub := &hevcStub{}
	h := testInstaller(t, stub, true)
	h.platform = "linux"
	res := h.ensure(false)
	if res.Supported || res.Installed {
		t.Errorf("non-Windows: %+v", res)
	}
	if len(stub.scripts) != 0 {
		t.Errorf("PowerShell must not run off Windows: %v", stub.scripts)
	}
}

// The embedded .appx is present and intact, so the single-file
// portable exe can install HEVC without the .appx beside it.
func TestHEVCEmbeddedAppx(t *testing.T) {
	if len(embeddedHEVCAppx) == 0 {
		t.Fatal("embedded .appx is empty")
	}
	if got := len(embeddedHEVCAppx); got != 2491371 {
		t.Errorf("embedded .appx size: got %d, want 2491371", got)
	}
	if string(embeddedHEVCAppx[:2]) != "PK" {
		t.Errorf("embedded .appx does not start with the ZIP magic PK")
	}
	// The temp-file fallback writes the same bytes, once.
	embeddedHEVCAppxPath = ""
	p1 := writeEmbeddedHEVCAppx()
	if p1 == "" {
		t.Fatal("writeEmbeddedHEVCAppx returned no path")
	}
	if p2 := writeEmbeddedHEVCAppx(); p2 != p1 {
		t.Errorf("second write returned %q, want the cached %q", p2, p1)
	}
	got, err := os.ReadFile(p1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(embeddedHEVCAppx) || string(got[:2]) != "PK" {
		t.Errorf("temp .appx is not the embedded bytes: %d bytes", len(got))
	}
}

// The settings row text for each outcome.
func TestHEVCStatusText(t *testing.T) {
	cases := []struct {
		res  hevcResult
		want string
	}{
		{hevcResult{Supported: false}, "仅 Windows 需要"},
		{hevcResult{Supported: true, Installed: true, AlreadyInstalled: true}, "已安装"},
		{hevcResult{Supported: true, Installed: true, InstalledNow: true}, "已安装（重启应用后生效）"},
		{hevcResult{Supported: true, OpenedInstaller: true}, "未安装，已打开安装程序（仅提示一次）"},
		{hevcResult{Supported: true, AlreadyPrompted: true}, "未安装（自动安装失败，可手动安装）"},
	}
	for _, tc := range cases {
		if got := hevcStatusText(tc.res); got != tc.want {
			t.Errorf("statusText(%+v): got %q, want %q", tc.res, got, tc.want)
		}
	}
}
