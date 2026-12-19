// CommitGuard inspects the Git index locally. Matched values never enter the report.
package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const usage = `CommitGuard 1.1  /  local staged-secret checks

  commitguard check [--json]   Review additions in the index
  commitguard status           Inspect the current hook without changing it
  commitguard install          Install a private copy in this repository
  commitguard uninstall        Remove only an unchanged managed hook
  commitguard demo [--json]    Run on synthetic input without a repository

Exit codes: 0 passed, 1 findings, 2 incomplete check or usage error.`

// Usage adapts the help text for the standalone and integrated binaries.
func Usage(command string) string {
	return strings.ReplaceAll(usage, "  commitguard ", "  "+command+" ")
}

func git(args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"--no-pager", "-c", "core.quotePath=true", "-c", "core.fsmonitor=false", "-c", "diff.suppressBlankEmpty=false"}, args...)...)
	silent(cmd)
	return cmd
}

func staged(r *Report) error {
	common := []string{"diff", "--cached", "--no-color", "--no-renames", "--no-relative", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMT", "--ignore-submodules=none"}
	paths, e := git(append(common, "--name-only", "-z", "--")...).Output()
	if e != nil {
		if errors.Is(e, exec.ErrNotFound) {
			return errors.New("Git was not found. Install Git and reopen Watchkit")
		}
		return errors.New("cannot read the Git index. Select a trusted working folder inside a Git repository")
	}
	for _, file := range bytes.Split(paths, []byte{0}) {
		if dotenv(string(file)) {
			r.add(string(file), 0, "environment file staged")
		}
	}
	cmd := git(append(common, "--patch", "--unified=0", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/", "--output-indicator-new=+", "--output-indicator-old=-", "--output-indicator-context= ", "--")...)
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return errors.New("cannot start Git diff")
	}
	scanErr := scan(pipe, r)
	if scanErr != nil {
		_ = pipe.Close()
		_ = cmd.Process.Kill()
	}
	e = cmd.Wait()
	if scanErr != nil {
		return scanErr
	}
	if e != nil {
		return errors.New("Git could not finish generating the staged patch")
	}
	return nil
}

func emit(r Report, asJSON bool, w io.Writer) int {
	if asJSON {
		if json.NewEncoder(w).Encode(r) != nil {
			return 2
		}
	} else {
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  %q", f.File)
			if f.Line > 0 {
				fmt.Fprintf(w, ":%d", f.Line)
			}
			fmt.Fprintf(w, "  %s\n", f.Rule)
		}
		if r.Truncated {
			fmt.Fprintln(w, "  More findings omitted.")
		}
		fmt.Fprintf(w, "CommitGuard | %d added lines inspected | %d binary patches skipped\n", r.Added, r.Binary)
		if len(r.Findings) > 0 {
			fmt.Fprintln(w, "BLOCKED | Remove sensitive data, stage the correction and retry.")
		}
		if len(r.Findings) == 0 {
			fmt.Fprintln(w, "PASS | No matching rule in the inspected lines.")
		}
	}
	if len(r.Findings) > 0 {
		return 1
	}
	return 0
}

var errCustom = errors.New("custom or unreadable core.hooksPath. Configure the existing hook to run commitguard check")

func hookPaths(create bool) (string, string, error) {
	if ok, e := git("rev-parse", "--is-inside-work-tree").Output(); e != nil || strings.TrimSpace(string(ok)) != "true" {
		return "", "", errors.New("run inside a Git worktree")
	}
	_, e := git("config", "--get", "core.hooksPath").Output()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 1 {
		return "", "", errCustom
	}
	d, e := git("rev-parse", "--git-common-dir").Output()
	if e != nil {
		return "", "", errors.New("cannot find Git directory")
	}
	dir := filepath.Join(strings.TrimSuffix(strings.TrimSuffix(string(d), "\n"), "\r"), "hooks")
	if create {
		if e = os.MkdirAll(dir, 0755); e != nil {
			return "", "", e
		}
	}
	if info, e := os.Lstat(dir); (e != nil && !errors.Is(e, os.ErrNotExist)) || (e == nil && !info.IsDir()) {
		return "", "", errors.New("hooks path is not a regular directory")
	}
	h := filepath.Join(dir, "pre-commit")
	b := h + ".commitguard"
	if runtime.GOOS == "windows" {
		b += ".exe"
	}
	return h, b, nil
}
func script(b string, content []byte) []byte {
	sum := sha256.Sum256(content)
	return scriptDigest(b, sum[:])
}
func scriptDigest(b string, sum []byte) []byte {
	return []byte(fmt.Sprintf("#!/bin/sh\n# CommitGuard managed hook %x\nexec \"$0%s\" check\n", sum, strings.TrimPrefix(filepath.Base(b), "pre-commit")))
}
func newFile(p string, data []byte) error {
	f, e := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0755)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(p)
	}
	return e
}

// Reading status must never create or replace a hook. Bound reads of foreign files.
func hookState() string {
	h, b, err := hookPaths(false)
	if errors.Is(err, errCustom) {
		return "custom"
	}
	if err != nil {
		return "unavailable"
	}
	return pairState(h, b)
}
func pairState(h, b string) string {
	hi, he := os.Lstat(h)
	bi, be := os.Lstat(b)
	if errors.Is(he, os.ErrNotExist) && errors.Is(be, os.ErrNotExist) {
		return "absent"
	}
	if he != nil || be != nil || !hi.Mode().IsRegular() || !bi.Mode().IsRegular() || hi.Size() > 1024 || bi.Size() > 64<<20 || bi.Size() == 0 {
		return "other"
	}
	hook, err := os.ReadFile(h)
	if err != nil {
		return "unavailable"
	}
	if !bytes.HasPrefix(hook, []byte("#!/bin/sh\n# CommitGuard managed hook ")) {
		return "other"
	}
	f, err := os.Open(b)
	if err != nil {
		return "unavailable"
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, 64<<20+1))
	if err != nil || n != bi.Size() {
		return "unavailable"
	}
	if !bytes.Equal(hook, scriptDigest(b, hash.Sum(nil))) {
		return "other"
	}
	if runtime.GOOS != "windows" && (hi.Mode()&0111 == 0 || bi.Mode()&0111 == 0) {
		return "disabled"
	}
	return "managed"
}
func manage(install bool) error {
	h, b, e := hookPaths(install)
	if e != nil {
		return e
	}
	if install {
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		blob, e := os.ReadFile(exe)
		if e != nil {
			return e
		}
		if e = newFile(b, blob); e != nil {
			return fmt.Errorf("cannot create private binary (no overwrite): %w", e)
		}
		if e = newFile(h, script(b, blob)); e != nil {
			_ = os.Remove(b)
			return fmt.Errorf("cannot create hook (no overwrite): %w", e)
		}
		fmt.Println("Installed CommitGuard in the repository's shared hooks directory.")
		return nil
	}
	if state := pairState(h, b); state != "managed" && state != "disabled" {
		return errors.New("managed hook missing, replaced or changed. Nothing removed")
	}
	if e = os.Remove(h); e != nil {
		return e
	}
	if e = os.Remove(b); e != nil {
		return e
	}
	fmt.Println("Removed CommitGuard hook and private binary.")
	return nil
}

func Run(args []string) int {
	if len(args) == 0 {
		args = []string{"check"}
	}
	asJSON := len(args) == 2 && args[1] == "--json"
	if len(args) > 1 && (!asJSON || (args[0] != "check" && args[0] != "demo")) {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	var e error
	switch args[0] {
	case "status":
		fmt.Println(hookState())
	case "install", "uninstall":
		e = manage(args[0] == "install")
	case "help", "-h", "--help":
		fmt.Println(usage)
	case "check", "demo":
		r := Report{Findings: []Finding{}}
		if args[0] == "demo" {
			patch := "diff --git a/demo b/demo\n+++ b/demo\n@@ -0,0 +1,2 @@\n+APP_MODE=dev\n+" + "API_TOKEN=" + "synthetic-example-value\n"
			e = scan(strings.NewReader(patch), &r)
		} else {
			e = staged(&r)
			if e == nil && asJSON {
				r.Hook = hookState()
			}
		}
		if e == nil {
			return emit(r, asJSON, os.Stdout)
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "CommitGuard:", e)
		return 2
	}
	return 0
}
