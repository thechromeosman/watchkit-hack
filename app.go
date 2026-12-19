// Watchkit is a single-user local application. No public listening addresses.
package main

import (
	"bytes"
	"commitguard/guard"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed Watchkit.html
var page []byte

//go:embed VERSION
var versionFile string

// Use exactly the same script hashes as the standalone page. Fail closed
// if the generated policy is missing.
var dashboardPolicy = func() string {
	prefix := []byte(`http-equiv="Content-Security-Policy" content="`)
	_, rest, ok := bytes.Cut(page, prefix)
	policy, _, end := bytes.Cut(rest, []byte{'"'})
	if !ok || !end || !bytes.Contains(policy, []byte("script-src 'sha256-")) {
		return "default-src 'none'; frame-ancestors 'none'"
	}
	return string(policy) + "; frame-ancestors 'none'"
}()

type application struct {
	host, key         string
	mu                sync.Mutex
	networkMu         sync.Mutex
	folder, selection string
	last              atomic.Int64
	quit              chan struct{}
	monitor           *monitor
}
type request struct {
	Action    string `json:"action"`
	Selection string `json:"selection"`
	Adapter   string `json:"adapter"`
	MDNS      bool   `json:"mdns"`
}
type object map[string]any

func nonce() string {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf[:])
}

func (a *application) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), payment=()")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", dashboardPolicy)
	if r.Host != a.host {
		http.Error(w, "Invalid host", 403)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
		return
	}
	if r.Method != "POST" || r.URL.Path != "/action" || r.Header.Get("Origin") != "http://"+a.host ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Watchkit")), []byte(a.key)) != 1 ||
		r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Invalid session", 403)
		return
	}
	var req request
	body := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	body.DisallowUnknownFields()
	if body.Decode(&req) != nil || body.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid request", 400)
		return
	}
	a.last.Store(time.Now().Unix())
	w.Header().Set("Content-Type", "application/json")
	result, e := a.act(r.Context(), req)
	if e != nil {
		result = object{"error": e.Error()}
	}
	json.NewEncoder(w).Encode(result)
}

func (a *application) act(ctx context.Context, req request) (any, error) {
	if req.Action == "ping" {
		return object{"ok": true}, nil
	}
	if req.Action == "quit" {
		if !a.mu.TryLock() {
			return nil, errors.New("Finish the folder or Git action before quitting.")
		}
		defer a.mu.Unlock()
		select {
		case a.quit <- struct{}{}:
		default:
		}
		return object{"ok": true}, nil
	}
	// A stop request waits for any snapshot in flight. Switching views no
	// longer leaves an mDNS listener open or blocks unrelated Git operations.
	switch req.Action {
	case "adapters":
		return adapters()
	case "observe", "stop":
		a.networkMu.Lock()
		defer a.networkMu.Unlock()
		if req.Action == "stop" {
			a.monitor.close()
			return object{"ok": true}, nil
		}
		result, e := a.monitor.read(ctx, req.Adapter, req.MDNS)
		if e != nil {
			a.monitor.close()
		}
		return result, e
	case "diagnostics":
		return diagnostics(ctx), nil
	}
	if !a.mu.TryLock() {
		return nil, errors.New("Another action is in progress. Finish it and retry.")
	}
	defer a.mu.Unlock()
	switch req.Action {
	case "pick":
		dir, e := pickFolder()
		if e != nil {
			return nil, e
		}
		if dir == "" {
			return object{"cancelled": true}, nil
		}
		a.folder = dir
		a.selection = nonce()
		return object{"folder": dir, "selection": a.selection}, nil
	case "check", "install", "uninstall", "status":
		if a.folder == "" || req.Selection != a.selection {
			return nil, errors.New("Select the repository again before continuing.")
		}
		return runGuard(ctx, a.folder, req.Action)
	}
	return nil, errors.New("Unknown action.")
}

// Local checks use synthetic inputs and report capabilities only. No device
// identifiers, Git paths or extension files are needed to run them.
func diagnostics(ctx context.Context) object {
	picker, network := desktopFeatures()
	_, ge := exec.LookPath("git")
	d := object{"folder": picker, "tables": network, "git": ge == nil, "scanner": false}
	if data, e := runGuard(ctx, "", "demo"); e == nil {
		if r, ok := data.(guard.Report); ok {
			d["scanner"] = len(r.Findings) == 1 && r.Findings[0].Line == 2 && r.Added == 2
		}
	}
	return d
}
func runGuard(ctx context.Context, dir, action string) (any, error) {
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	return runGuardAt(ctx, exe, dir, action)
}
func runGuardAt(ctx context.Context, exe, dir, action string) (any, error) {
	args := []string{action}
	reportAction := action == "check" || action == "demo"
	if reportAction {
		args = append(args, "--json")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = dir
	hide(cmd)
	// A desktop launch must not inherit an unrelated worktree or alternate index.
	for _, item := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(item), "GIT_") {
			cmd.Env = append(cmd.Env, item)
		}
	}
	var out, errout bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errout
	e := cmd.Run()
	if ctx.Err() != nil {
		return nil, errors.New("Git check timed out. Inspect the repository before retrying.")
	}
	if e != nil {
		var exit *exec.ExitError
		if !(reportAction && errors.As(e, &exit) && exit.ExitCode() == 1) {
			if errout.Len() > 0 {
				return nil, errors.New(strings.TrimSpace(errout.String()))
			}
			return nil, errors.New("Could not run CommitGuard. Check the folder and Git installation.")
		}
	}
	if reportAction {
		var report guard.Report
		if json.Unmarshal(out.Bytes(), &report) != nil || report.Findings == nil || (len(report.Findings) > 0) != (e != nil) {
			return nil, errors.New("Incomplete result. No pass was recorded.")
		}
		return report, nil
	}
	if action == "status" {
		return object{"state": strings.TrimSpace(out.String())}, nil
	}
	return object{"message": strings.TrimSpace(out.String())}, nil
}

func serve(headless bool) error {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer listener.Close()
	a := &application{host: listener.Addr().String(), key: nonce(), quit: make(chan struct{}, 1), monitor: &monitor{}}
	a.last.Store(time.Now().Unix())
	server := &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	defer server.Close()
	failures := make(chan error, 1)
	go func() { failures <- server.Serve(listener) }()
	url := "http://" + a.host + "/#" + a.key
	if headless {
		fmt.Println(url)
	} else if e := openWindow(url); e != nil {
		return e
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.quit:
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
			defer cancel()
			return server.Shutdown(ctx)
		case <-ticker.C:
			now := time.Now()
			if now.Unix()-a.last.Load() > 150 {
				return nil
			}
			if a.networkMu.TryLock() {
				if now.Sub(a.monitor.refreshed) > 18*time.Second {
					a.monitor.close()
				}
				a.networkMu.Unlock()
			}
		case e := <-failures:
			return fmt.Errorf("local dashboard: %w", e)
		}
	}
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println("Watchkit " + strings.TrimSpace(versionFile))
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Print("Watchkit " + strings.TrimSpace(versionFile) + "\n\nRun watchkit to open the local dashboard.\n  watchkit --local-server   Print a private loopback link instead of launching a browser\n  watchkit --version        Display the installed version\n\n")
		fmt.Println(guard.Usage("watchkit"))
		return
	}

	headless := len(os.Args) == 2 && os.Args[1] == "--local-server"
	if len(os.Args) > 1 && !headless {
		os.Exit(guard.Run(os.Args[1:]))
	}
	if e := serve(headless); e != nil {
		showError(e.Error())
		os.Exit(2)
	}
}
