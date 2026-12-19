package guard

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	for _, tt := range []struct{ s, rule string }{
		{"AKIA" + strings.Repeat("A", 16), "AWS access key ID"},
		{"ghp_" + strings.Repeat("a", 36), "GitHub token"},
		{"AIza" + strings.Repeat("c", 35), "Google API key"},
		{"-----BEGIN " + "RSA PRIVATE KEY-----", "private key header"},
		{"export SERVICE_API_KEY=" + "abcdefghi", "sensitive assignment"},
		{`{"clientSecret":"` + "example-value" + `"}`, "sensitive assignment"},
		{"Ab2L8kcUD3/+zT5q" + "RmgWPxV9X7Ys4EHw", "high-entropy string"},
		{"password=$SECRET", ""}, {"token=process.env.TOKEN", ""},
		{"let q = 1234", ""}, {"deadbeefdeadbeefdeadbeefdeadbeef", ""},
	} {
		if got := classify(tt.s); got != tt.rule {
			t.Errorf("got %q, want %q", got, tt.rule)
		}
	}
}
func TestPatchAndRedaction(t *testing.T) {
	fixture := "synthetic-sensitive"
	patch := strings.Join([]string{
		"+++ b/old name\t", "@@ -7 +8,2 @@", "-KEY=old", "+++ b/code",
		fmt.Sprintf("+PASSWORD=%s", fixture), "@@ -14,0 +16 @@",
		fmt.Sprintf("+TOKEN=%s", fixture), "",
	}, "\n")
	r := Report{}
	if e := scan(strings.NewReader(patch), &r); e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 2 || r.Findings[0].Line != 9 || r.Findings[1].Line != 16 || r.Findings[0].File != "old name" {
		t.Fatal(r)
	}
	for _, j := range []bool{true, false} {
		var b bytes.Buffer
		if emit(r, j, &b) != 1 || strings.Contains(b.String(), fixture) {
			t.Fatal("unexpected output")
		}
	}
}
func TestIncomplete(t *testing.T) {
	for _, p := range []string{"@@ -0 +1 @@\n+oops", strings.Repeat("z", 4<<20)} {
		if scan(strings.NewReader(p), &Report{}) == nil {
			t.Fatal("incomplete scan passed")
		}
	}
}
func TestEnvNames(t *testing.T) {
	if !dotenv("x/.env.production") || dotenv(".env.example") || !dotenv(".env") || dotenv("venv") {
		t.Fatal("environment policy")
	}
}
func repo(t *testing.T) func(...string) {
	t.Helper()
	old, _ := os.Getwd()
	tmp := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(tmp, "empty-config"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	if e := os.Chdir(tmp); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	g := func(a ...string) {
		t.Helper()
		if b, e := git(a...).CombinedOutput(); e != nil {
			t.Fatalf("git %v: %s %v", a, b, e)
		}
	}
	g("init", "-q")
	g("config", "user.email", "test@example.invalid")
	g("config", "user.name", "Test")
	return g
}
func put(t *testing.T, file, content string) {
	if e := os.WriteFile(file, []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
}
func TestIndexOnly(t *testing.T) {
	g := repo(t)
	p := "a file with spaces.txt"
	put(t, p, "a\nb\npassword="+"synthetic-value\n")
	g("add", p)
	put(t, p, "clean")
	r := Report{}
	if e := staged(&r); e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 1 || r.Findings[0].Line != 3 || r.Findings[0].File != p {
		t.Fatal(r)
	}
	g("commit", "-qm", "base")
	g("add", p)
	put(t, p, "token="+"synthetic-value")
	put(t, ".env", "")
	g("add", ".env")
	r = Report{}
	if e := staged(&r); e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 1 || r.Findings[0].File != ".env" || r.Added != 1 {
		t.Fatal(r)
	}
}
func TestManagedHook(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	bin := filepath.Join(t.TempDir(), "cg.exe")
	if out, e := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "..").CombinedOutput(); e != nil {
		t.Fatalf("%s: %v", out, e)
	}
	g := repo(t)
	call := func(arg string, ok bool) {
		t.Helper()
		out, e := exec.Command(bin, arg).CombinedOutput()
		if (e == nil) != ok {
			t.Fatalf("%s: %s %v", arg, out, e)
		}
	}
	h := filepath.Join(".git", "hooks", "pre-commit")
	put(t, h, "custom")
	call("install", false)
	if b, _ := os.ReadFile(h); string(b) != "custom" {
		t.Fatal("overwrote hook")
	}
	if e := os.Remove(h); e != nil {
		t.Fatal(e)
	}
	call("install", true)
	if state := hookState(); state != "managed" {
		t.Fatal(state)
	}
	put(t, "app", "token="+"synthetic-value")
	g("add", "app")
	if b, e := git("commit", "-qm", "bad").CombinedOutput(); e == nil || !bytes.Contains(b, []byte("BLOCKED")) || bytes.Contains(b, []byte("synthetic-value")) {
		t.Fatalf("hook output %s %v", b, e)
	}
	put(t, "app", "clean")
	g("add", "app")
	g("commit", "-qm", "clean")
	call("uninstall", true)
	call("install", true)
	if state := hookState(); state != "managed" {
		t.Fatal(state)
	}
	put(t, h, "edited")
	call("uninstall", false)
	g("config", "core.hooksPath", "elsewhere")
	call("install", false)
}

func TestEntireIndexFromSubfolder(t *testing.T) {
	g := repo(t)
	g("config", "diff.relative", "true")
	g("config", "diff.mnemonicPrefix", "true")
	if e := os.Mkdir("child directory", 0700); e != nil {
		t.Fatal(e)
	}
	put(t, "config file.txt", "password="+"\"my dummy test value\"\n")
	put(t, ".env.dev", "")
	g("add", ".")
	if e := os.Chdir("child directory"); e != nil {
		t.Fatal(e)
	}
	r := Report{}
	if e := staged(&r); e != nil {
		t.Fatal(e)
	}
	if r.Added != 1 || len(r.Findings) != 2 || r.Findings[1].File != "config file.txt" {
		t.Fatalf("subfolder selection lost staged additions: %+v", r)
	}
}
func TestQuotedAssignments(t *testing.T) {
	for _, v := range []string{"\"my test phrase\"", "'ab # test!'", "$9w#notavariable", "\"$9-a test\""} {
		if classify(fmt.Sprintf("db_password=%s", v)) == "" {
			t.Errorf("missed synthetic %q", v)
		}
	}
	for _, v := range []string{"$APP_KEY", "${APP_KEY}", "process.env.APP_KEY", "os.getenv('SAMPLE')", "<placeholder>", "\"xxxxxx\""} {
		if classify(fmt.Sprintf("AUTH_TOKEN=%s", v)) != "" {
			t.Errorf("flagged reference %q", v)
		}
	}
}
func TestPartialHunkFailsClosed(t *testing.T) {
	for _, patch := range []string{"+++ b/app\n@@ -0,0 +1,2 @@\n+ok\n", "+++ b/app\n@@ -1,2 +1 @@\n-old\n+new\n", "+++ b/app\n@@ -0,0 +1 @@\n+one\n+extra\n"} {
		if scan(strings.NewReader(patch), &Report{}) == nil {
			t.Error("accepted incomplete or oversized hunk")
		}
	}
}
func TestHookInspectionPreservesExistingFiles(t *testing.T) {
	g := repo(t)
	h := filepath.Join(".git", "hooks", "pre-commit")
	if state := hookState(); state != "absent" {
		t.Fatal(state)
	}
	put(t, h, "custom")
	if state := hookState(); state != "other" {
		t.Fatal(state)
	}
	g("config", "core.hooksPath", "custom")
	if state := hookState(); state != "custom" {
		t.Fatal(state)
	}
}

func TestScriptDigestIsNotASecret(t *testing.T) {
	digest := "Ab2L8kcUD3/+zT5q" + "RmgWPxV9X7Ys4EHw" + "ABCD1234FGH"
	if len(digest) != 43 {
		t.Fatal("fixture length")
	}
	csp := "Content-Security-Policy: script-src 'sha256-" + digest + "='"
	if classify(csp) != "" {
		t.Fatal("public digest flagged")
	}
	if classify(csp+" "+digest) == "" {
		t.Fatal("unrelated string suppressed")
	}
	if classify(csp+" "+"ghp_"+strings.Repeat("a", 36)) == "" {
		t.Fatal("provider rule suppressed")
	}
}
