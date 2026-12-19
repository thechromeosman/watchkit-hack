package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

func dll(name string) *syscall.LazyDLL {
	return syscall.NewLazyDLL(filepath.Join(os.Getenv("SystemRoot"), "System32", name))
}

var shell = dll("shell32.dll")
var ole = dll("ole32.dll")

func wide(s string) *uint16 {
	p, e := syscall.UTF16PtrFromString(s)
	if e != nil {
		panic(e)
	}
	return p
}
func showError(message string) {
	dll("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(wide(message))), uintptr(unsafe.Pointer(wide("Watchkit"))), 0x10)
}
func hide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
func openWindow(url string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	initialized, _, _ := ole.NewProc("OleInitialize").Call(0)
	if int32(initialized) >= 0 {
		defer ole.NewProc("OleUninitialize").Call()
	}

	// Use the installed browser. Nothing is downloaded or added to the browser.
	rc, _, _ := shell.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(wide("open"))), uintptr(unsafe.Pointer(wide(url))), 0, 0, 1)
	if rc <= 32 {
		return errors.New("Could not open the default web browser. Check Windows default apps.")
	}
	return nil
}

func pickFolder() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	code, _, _ := ole.NewProc("OleInitialize").Call(0)
	if int32(code) < 0 {
		return "", errors.New("Windows could not start the folder picker.")
	}
	defer ole.NewProc("OleUninitialize").Call()
	var display, path [260]uint16
	info := struct {
		Owner, Root    uintptr
		Name, Title    *uint16
		Flags          uint32
		Callback, Data uintptr
		Image          int32
	}{Name: &display[0], Title: wide("Choose a trusted Git working folder for CommitGuard"), Flags: 0x0001 | 0x0040 | 0x0010}
	pidl, _, _ := shell.NewProc("SHBrowseForFolderW").Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(info)
	if pidl == 0 {
		return "", nil
	}
	defer ole.NewProc("CoTaskMemFree").Call(pidl)
	ok, _, _ := shell.NewProc("SHGetPathFromIDListW").Call(pidl, uintptr(unsafe.Pointer(&path[0])))
	if ok == 0 {
		return "", errors.New("Choose a local folder with a shorter path.")
	}
	return syscall.UTF16ToString(path[:]), nil
}

var ipHelper = dll("iphlpapi.dll")

// API selection is internal. The browser never supplies a DLL, procedure or
// executable name. Reallocate when the OS table grows between calls.
func systemTable(name string) ([]byte, error) {
	var size uint32 = 4096
	proc := ipHelper.NewProc(name)
	if err := proc.Find(); err != nil {
		return nil, err
	}
	for i := 0; i < 5; i++ {
		if size < 4 || size > 32*1024*1024 {
			return nil, errors.New("invalid system table size")
		}
		buf := make([]byte, int(size))
		status, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		switch status {
		case 0:
			if size < 4 || int(size) > len(buf) {
				return nil, errors.New("invalid Windows table length")
			}
			return buf[:size], nil
		case 232:
			return make([]byte, 4), nil // ERROR_NO_DATA
		case 122:
			continue // ERROR_INSUFFICIENT_BUFFER
		default:
			return nil, syscall.Errno(status)
		}
	}
	return nil, errors.New("Windows table changed while reading")
}
func desktopFeatures() (bool, bool) {
	shellOK := shell.NewProc("SHBrowseForFolderW").Find() == nil && shell.NewProc("SHGetPathFromIDListW").Find() == nil
	netOK := ipHelper.NewProc("GetIpNetTable").Find() == nil && ipHelper.NewProc("GetTcpTable").Find() == nil
	return shellOK, netOK
}

func platformTables(chosen adapter) (map[string]string, map[string]bool, []string, error) {
	raw, e := systemTable("GetIpNetTable")
	if e != nil {
		return nil, nil, nil, errors.New("The Windows neighbor cache is unavailable. Check that the adapter is active")
	}
	table, e := parseNeighbors(raw, chosen.Index)
	if e != nil {
		return nil, nil, nil, e
	}
	warnings := []string{}
	raw, e = systemTable("GetTcpTable")
	var web map[string]bool
	if e == nil {
		web, e = parseConnections(raw, chosen.IP, table)
	}
	if e != nil {
		warnings = append(warnings, "TCP metadata unavailable.")
	}

	return table, web, warnings, nil
}
