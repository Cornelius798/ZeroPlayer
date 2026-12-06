//go:build !windows

package main

import "syscall"

// hevcSysProcAttr is nil off Windows: PowerShell never runs there.
func hevcSysProcAttr() *syscall.SysProcAttr { return nil }
