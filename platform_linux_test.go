package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxCacheScoped(t *testing.T) {
	text := "IP address HW type Flags HW address Mask Device\n" +
		"192.168.0.5 0x1 0x2 02:00:00:00:01:02 * test0\n" +
		"192.168.0.5 0x1 0x2 02:00:00:00:11:22 * test1\n" +
		"192.168.0.6 0x1 0x0 02:00:00:00:01:03 * test0\n" +
		"192.168.0.7 0x1 0x2 00:00:00:00:00:00 * test0\n" +
		"192.168.0.8 0x1 0x2 01:00:00:00:00:02 * test0\n" +
		"203.0.113.1 0x1 0x2 02:00:00:00:01:09 * test0\n" +
		"169.254.1.1 0x1 0x6 02:00:00:00:02:02 * test0\n"
	peers, e := linuxNeighbors(strings.NewReader(text), "test0")
	if e != nil || len(peers) != 2 || peers["192.168.0.5"] != "02:00:00:00:01:02" {
		t.Fatal(peers, e)
	}
	if _, err := linuxNeighbors(strings.NewReader("partial"), "test0"); err == nil {
		t.Fatal("malformed header accepted")
	}
}
func TestLinuxTCPScoped(t *testing.T) {
	addr := func(end byte) string {
		return fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{192, 168, 0, end}))
	}
	table := map[string]string{"192.168.0.5": "02:00:00:00:01:02"}
	for _, v := range []struct {
		local, remote                byte
		localPort, remotePort, state string
		want                         bool
	}{
		{1, 5, "C123", "0050", "01", true}, {1, 5, "0050", "B123", "01", true}, {1, 5, "0000", "01BB", "01", false},
		{9, 5, "0000", "0050", "01", false}, {1, 8, "0050", "B123", "01", false}, {1, 5, "C123", "0050", "0A", false},
	} {
		row := fmt.Sprintf("sl local_address rem_address st\n0: %s:%s %s:%s %s\n", addr(v.local), v.localPort, addr(v.remote), v.remotePort, v.state)
		got, e := linuxConnections(strings.NewReader(row), "192.168.0.1", table)
		if e != nil || got["192.168.0.5"] != v.want {
			t.Fatalf("unexpected TCP result %v %v", got, e)
		}
	}
	for _, s := range []string{"short", "abcd:0", "00000000:bczz", "zzzzzzzz:0050"} {
		if _, _, ok := endpoint(s); ok {
			t.Fatal(s)
		}
	}
}
func TestLinuxPicker(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("DISPLAY", ":test")
	t.Setenv("XDG_CURRENT_DESKTOP", "GNOME")
	name := filepath.Join(dir, "Demo folder ü & name")
	if err := os.Mkdir(name, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PICKED", name)
	for _, program := range []string{"zenity", "kdialog"} {
		file := filepath.Join(dir, program)
		if err := os.WriteFile(file, []byte("#!/bin/sh\nprintf '%s\\n' \"$PICKED\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if selectDialog() != "zenity" {
		t.Fatal("missing zenity preference")
	}
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	if selectDialog() != "kdialog" {
		t.Fatal("missing KDE preference")
	}
	if got, e := pickFolder(); e != nil || got != name {
		t.Fatalf("picker %q %v", got, e)
	}
	for _, bad := range []string{"relative", "/tmp\n/tmp", filepath.Join(dir, "zenity")} {
		t.Setenv("PICKED", bad)
		if _, e := pickFolder(); e == nil {
			t.Errorf("invalid selection accepted")
		}
	}
	if e := os.WriteFile(filepath.Join(dir, "kdialog"), []byte("#!/bin/sh\nexit 1\n"), 0700); e != nil {
		t.Fatal(e)
	}
	if path, e := pickFolder(); path != "" || e != nil {
		t.Fatal("cancel failed")
	}
}
func TestNoDisplay(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	if openWindow("http://127.0.0.1/") == nil {
		t.Fatal("missing graphical context accepted")
	}
	if _, e := pickFolder(); e == nil {
		t.Fatal("missing graphical context accepted")
	}
}
