package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
)

// HEVC Video Extension auto-install (Windows only).
//
// Without the extension the WebView plays the sound but the picture
// stays black. On first launch the app checks whether
// Microsoft.HEVCVideoExtension is installed, looking both at the
// current user and at -AllUsers (a package installed under admin is
// missed by the current-user check alone). When it is missing, the
// bundled official .appx is installed silently with Add-AppxPackage;
// when that fails, the App Installer is opened exactly once, gated by
// the hevcInstallerPrompted setting. Nothing here blocks startup, and
// nothing here touches which stream or codec an episode plays.

const (
	hevcPackageName = "Microsoft.HEVCVideoExtension"
	hevcAppxFile    = "HEVCVideoExtension.appx"
)

// embeddedHEVCAppx is the bundled official .appx, embedded so the
// single-file portable exe can install HEVC without the .appx sitting
// beside it. The on-disk .appx still wins when present (the ZIP and the
// installer ship it); the embedded copy is only the fallback.
//
//go:embed resources/HEVCVideoExtension.appx
var embeddedHEVCAppx []byte

// embeddedHEVCAppxPath is the temp file the embedded .appx was written
// to, once per process. The OS cleans TEMP; it is never deleted mid-run.
var embeddedHEVCAppxPath string

// writeEmbeddedHEVCAppx writes the embedded .appx to a temp file once
// and returns its path, or "" when it cannot be written.
func writeEmbeddedHEVCAppx() string {
	if embeddedHEVCAppxPath != "" {
		return embeddedHEVCAppxPath
	}
	if len(embeddedHEVCAppx) == 0 {
		return ""
	}
	f, err := os.CreateTemp("", "HEVCVideoExtension-*.appx")
	if err != nil {
		return ""
	}
	if _, err := f.Write(embeddedHEVCAppx); err != nil {
		f.Close()
		os.Remove(f.Name())
		return ""
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return ""
	}
	embeddedHEVCAppxPath = f.Name()
	return embeddedHEVCAppxPath
}

// hevcRunner runs a PowerShell script, returning its stdout. An error
// carries the last line of stderr, as the detail of a failure.
type hevcRunner func(script string, timeout time.Duration) (string, error)

// hevcResult is what one ensure run found and did.
type hevcResult struct {
	Supported        bool
	Installed        bool // the extension is there after this run
	AlreadyInstalled bool
	InstalledNow     bool
	NeedsRestart     bool
	OpenedInstaller  bool
	AlreadyPrompted  bool
	Error            string
}

// hevcInstaller is the HEVC check and install, with its dependencies
// injected so tests can stand in for PowerShell and the App Installer.
type hevcInstaller struct {
	platform string // runtime.GOOS
	runPS    hevcRunner
	appxPath func() string
	openAppx func(path string) error
}

// defaultHEVCInstaller is the real one: PowerShell, the bundled .appx,
// and the App Installer.
var defaultHEVCInstaller = &hevcInstaller{
	platform: runtime.GOOS,
	runPS:    runPowerShell,
	appxPath: defaultHEVCAppxPath,
	openAppx: openHEVCAppx,
}

// runPowerShell runs script in powershell.exe, hidden, with a timeout.
func runPowerShell(script string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = hevcSysProcAttr()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		if i := strings.LastIndex(detail, "\n"); i >= 0 {
			detail = strings.TrimSpace(detail[i+1:])
		}
		return string(out), errors.New(detail)
	}
	return string(out), nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// defaultHEVCAppxPath is the bundled .appx: the app's resources
// directory (the exe's directory on Windows), or resources/ under the
// working directory when run from source. When no on-disk copy exists —
// the single-file portable exe — the embedded copy is written to a temp
// file once and that path is returned, so the install still works. It
// returns where it looked even when the file is missing, so the error
// names the place.
func defaultHEVCAppxPath() string {
	if dir, err := mygo.App.Path(mygo.PathResources); err == nil && dir != "" {
		if p := filepath.Join(dir, hevcAppxFile); fileExists(p) {
			return p
		}
	}
	if exe := exeDir(); exe != "" {
		if p := filepath.Join(exe, hevcAppxFile); fileExists(p) {
			return p
		}
	}
	if p, err := filepath.Abs(filepath.Join("resources", hevcAppxFile)); err == nil && fileExists(p) {
		return p
	}
	if p := writeEmbeddedHEVCAppx(); p != "" {
		return p
	}
	if dir, err := mygo.App.Path(mygo.PathResources); err == nil && dir != "" {
		return filepath.Join(dir, hevcAppxFile)
	}
	return filepath.Join(exeDir(), hevcAppxFile)
}

// openHEVCAppx opens the .appx with its default handler, the App
// Installer.
func openHEVCAppx(path string) error {
	return exec.Command("cmd.exe", "/c", "start", "", path).Start()
}

// checkOne asks one side (the current user, or all users) whether the
// extension is installed. A failed check counts as not found.
func (h *hevcInstaller) checkOne(allUsers bool) bool {
	flag := ""
	if allUsers {
		flag = " -AllUsers"
	}
	out, err := h.runPS(`Get-AppxPackage`+flag+` -Name `+hevcPackageName+` | Select-Object -ExpandProperty PackageFullName`, 30*time.Second)
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) != ""
}

// isInstalled is whether either side has the extension.
func (h *hevcInstaller) isInstalled() bool {
	if h.checkOne(false) {
		return true
	}
	return h.checkOne(true)
}

// installSilently installs the bundled .appx without a window, then
// checks it took. It reports whether the extension is there now.
func (h *hevcInstaller) installSilently() (ok bool, errStr string) {
	appx := h.appxPath()
	if !fileExists(appx) {
		return false, "未找到随包的 HEVC 扩展：" + appx
	}
	// A single quote in the path is doubled (PowerShell escaping).
	quoted := "'" + strings.ReplaceAll(appx, "'", "''") + "'"
	_, err := h.runPS(`Add-AppxPackage -Path `+quoted, 120*time.Second)
	if err != nil {
		return false, err.Error()
	}
	if h.isInstalled() {
		return true, ""
	}
	return false, "安装后仍未找到 HEVC 扩展"
}

// ensure is the whole check: installed already, installed now, or the
// App Installer opened once. It never panics and never blocks the
// caller for long; a missing .appx just fails.
func (h *hevcInstaller) ensure(prompted bool) (res hevcResult) {
	if h.platform != "windows" {
		return hevcResult{Supported: false}
	}
	res.Supported = true
	defer func() {
		// A bug in a check must not take the app down with it.
		if r := recover(); r != nil {
			res = hevcResult{Supported: true, Error: "HEVC 检查异常"}
		}
	}()
	if h.isInstalled() {
		res.Installed, res.AlreadyInstalled = true, true
		return res
	}
	if ok, errStr := h.installSilently(); ok {
		res.Installed, res.InstalledNow, res.NeedsRestart = true, true, true
		return res
	} else {
		res.Error = errStr
	}
	// Silent install failed: the App Installer pops once, unless it
	// already did, or there is no .appx to open it with.
	if !prompted && h.openAppx != nil && fileExists(h.appxPath()) {
		if err := h.openAppx(h.appxPath()); err == nil {
			res.OpenedInstaller = true
		}
		return res
	}
	res.AlreadyPrompted = prompted
	return res
}

// hevcStatusText is the settings row for an ensure result.
func hevcStatusText(res hevcResult) string {
	switch {
	case !res.Supported:
		return "仅 Windows 需要"
	case res.AlreadyInstalled:
		return "已安装"
	case res.InstalledNow:
		return "已安装（重启应用后生效）"
	case res.OpenedInstaller:
		return "未安装，已打开安装程序（仅提示一次）"
	case res.AlreadyPrompted:
		return "未安装（自动安装失败，可手动安装）"
	case res.Error != "":
		return "未安装：" + res.Error
	default:
		return "未安装"
	}
}

// ensureHEVC checks for the HEVC Video Extension and installs the
// bundled .appx when it is missing. It runs in the background and never
// blocks startup; the settings row shows what it found.
func (a *app) ensureHEVC() {
	res := defaultHEVCInstaller.ensure(a.hevcPrompted)
	if a.win == nil {
		return
	}
	a.win.Update(func() {
		a.hevcStatus = hevcStatusText(res)
		if res.OpenedInstaller && !a.hevcPrompted {
			a.hevcPrompted = true
			a.syncSettings()
		}
		a.win.Invalidate()
	})
}
