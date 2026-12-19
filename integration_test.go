package main

import (
	"bytes"
	"commitguard/guard"
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDesktopGitBridge(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles a child process")
	}
	path := filepath.Join(t.TempDir(), "Watchkit test.exe")
	args := []string{"build", "-buildvcs=false", "-o", path}
	if runtime.GOOS == "windows" {
		args = append(args, "-ldflags=-H=windowsgui")
	}
	if out, err := exec.Command("go", append(args, ".")...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %s %v", out, err)
	}
	root := filepath.Join(t.TempDir(), "Prøject with spaces")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	// Isolate the test repository without touching the runner's own configuration.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("git: %s %v", out, e)
		}
	}
	git("init", "-q")
	git("config", "core.autocrlf", "false")
	git("config", "diff.relative", "true")
	git("config", "user.name", "Exercise")
	git("config", "user.email", "test@example.invalid")
	child := filepath.Join(root, "sub")
	if e := os.Mkdir(child, 0700); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "café.txt")
	put := func(s string) {
		t.Helper()
		if e := os.WriteFile(file, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
		git("add", "--", "café.txt")
	}
	call := func(action string) any {
		t.Helper()
		r, e := runGuardAt(context.Background(), path, child, action)
		if e != nil {
			t.Fatal(action, e)
		}
		return r
	}
	put("a\r\npassword=" + "\"my test value\"\r\n")
	r := call("check").(guard.Report)
	if r.Hook != "absent" || r.Added != 2 || len(r.Findings) != 1 || r.Findings[0].Line != 2 || r.Findings[0].File != "café.txt" {
		t.Fatalf("%+v", r)
	}
	call("install")
	if call("status").(object)["state"] != "managed" {
		t.Fatal("hook was not installed")
	}
	put(strings.Repeat("a", 4<<20))
	if _, e := runGuardAt(context.Background(), path, child, "check"); e == nil {
		t.Fatal("oversize line passed")
	}
	if call("status").(object)["state"] != "managed" {
		t.Fatal("cannot inspect hook after failed scan")
	}
	call("uninstall")
	put("safe text\n")
	if r := call("check").(guard.Report); r.Hook != "absent" || len(r.Findings) > 0 {
		t.Fatalf("%+v", r)
	}
	git("commit", "-qm", "base")
	put("changed line\nsecond\nthird")
	if r := call("check").(guard.Report); r.Added != 3 {
		t.Fatal(r)
	}
}

func TestPolicyAndLimits(t *testing.T) {
	if !strings.Contains(dashboardPolicy, "script-src 'sha256-") || strings.Contains(dashboardPolicy, "script-src 'unsafe-inline'") || !strings.Contains(dashboardPolicy, "frame-ancestors 'none'") {
		t.Fatal("script policy missing")
	}
	a := &application{host: "127.0.0.1:1234", key: nonce(), monitor: &monitor{}}
	req := httptest.NewRequest("POST", "http://"+a.host+"/action", bytes.NewBufferString(`{"action":"ping"}`+strings.Repeat(" ", 4097)))
	req.Header.Set("X-Watchkit", a.key)
	req.Header.Set("Origin", "http://"+a.host)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Error("oversized request accepted")
	}
}

func TestStopWhileGitIsBusy(t *testing.T) {
	a := &application{monitor: &monitor{source: "demo"}, quit: make(chan struct{}, 1)}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, e := a.act(context.Background(), request{Action: "stop"}); e != nil || a.monitor.source != "" {
		t.Fatal("stop was lost")
	}
	if _, e := a.act(context.Background(), request{Action: "quit"}); e == nil {
		t.Fatal("quit interrupted an update")
	}
}
func TestStopWaitsForSnapshot(t *testing.T) {
	a := &application{monitor: &monitor{source: "test"}}
	a.networkMu.Lock()
	done := make(chan error, 1)
	go func() { _, e := a.act(context.Background(), request{Action: "stop"}); done <- e }()
	a.networkMu.Unlock()
	select {
	case e := <-done:
		if e != nil || a.monitor.source != "" {
			t.Fatal("stop did not clean up")
		}
	case <-time.After(time.Second):
		t.Fatal("stop timed out")
	}
}
