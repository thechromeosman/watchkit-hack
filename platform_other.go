//go:build !windows && !linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Development harness for platforms without a desktop integration.
func hide(cmd *exec.Cmd) {}
func pickFolder() (string, error) {
	return "", errors.New("The folder picker requires the Windows build.")
}
func openWindow(url string) error { fmt.Println(url); return nil }
func showError(msg string)        { fmt.Fprintln(os.Stderr, msg) }

func platformTables(adapter) (map[string]string, map[string]bool, []string, error) {
	return nil, nil, nil, errors.New("unsupported platform")
}
func desktopFeatures() (bool, bool) { return false, false }
