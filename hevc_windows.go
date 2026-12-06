//go:build windows

package main

import "syscall"

// hevcSysProcAttr hides the PowerShell window on Windows.
func hevcSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}
