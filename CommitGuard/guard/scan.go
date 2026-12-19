package guard

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
)

type Finding struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
	Rule string `json:"rule"`
}
type Report struct {
	Hook      string    `json:"hook_state,omitempty"`
	Findings  []Finding `json:"findings"`
	Added     int       `json:"added_lines"`
	Binary    int       `json:"binary_skipped"`
	Truncated bool      `json:"findings_truncated"`
}

func (r *Report) add(file string, line int, rule string) {
	if len(r.Findings) >= 100 {
		r.Truncated = true
		return
	}
	r.Findings = append(r.Findings, Finding{file, line, rule})
}

var providers = []struct {
	label   string
	pattern *regexp.Regexp
}{
	{"private key header", regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----`)},
	{"AWS access key ID", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[a-zA-Z0-9]{32,255}|github_pat_[a-zA-Z0-9_]{40,255})\b`)},
	{"Google API key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{35}`)},
	{"Stripe secret", regexp.MustCompile(`\b[rs]k_(live|test)_[A-Za-z0-9]{16,}`)},
	{"Slack token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{12,}`)},
	{"API key", regexp.MustCompile(`\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{24,}`)},
	{"JSON web token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"credential in URL", regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@`)},
}
var (
	assignment = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:[a-z0-9_-]*[_-])?(?:[a-z0-9]*(?:password|passwd|secret|token|apikey)|api[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret|pwd|auth)["']?\s*(?::=|:|=)\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^"'\s,;(){}]+))`)
	variable   = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)
	scriptHash = regexp.MustCompile(`'sha256-[A-Za-z0-9+/]{43}='`)
	candidate  = regexp.MustCompile(`[a-zA-Z0-9_+/-]{28,}`)
	hex        = regexp.MustCompile(`^[a-fA-F0-9]+$`)
	chunk      = regexp.MustCompile(`^@@ -[0-9]+(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@`)
)

func placeholder(s string) bool {
	v := strings.ToLower(s)
	if variable.MatchString(v) || strings.HasPrefix(v, "process.env.") || strings.HasPrefix(v, "os.getenv") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "import.meta.env.") {
		return true
	}
	switch v {
	case "example", "placeholder", "changeme", "replace_me", "your_api_key", "redacted", "undefined", "password_here":
		return true
	}
	return strings.Trim(v, "*x-") == ""
}

func highEntropy(s string) bool {
	// Ignore common hexadecimal digests. Provider and assignment rules still apply.
	if hex.MatchString(s) {
		switch len(s) {
		case 32, 40, 64, 96, 128:
			return false
		}
	}
	var counts [128]int
	digit, lower, upper := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 128 {
			return false
		}
		counts[c]++
		digit = digit || c >= '0' && c <= '9'
		lower = lower || c >= 'a' && c <= 'z'
		upper = upper || c >= 'A' && c <= 'Z'
	}
	if !digit || !lower || !upper {
		return false
	}
	h := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h >= 4.35
}

func classify(s string) string {
	for _, p := range providers {
		if p.pattern.MatchString(s) {
			return p.label
		}
	}
	for _, m := range assignment.FindAllStringSubmatch(s, -1) {
		value := m[1] + m[2] + m[3]
		if len(value) >= 6 && !placeholder(value) {
			return "sensitive assignment"
		}
	}
	// Only exclude the exact public script digest syntax from the entropy pass.
	// The provider and assignment checks above still see the complete line.
	if strings.Contains(s, "script-src ") && strings.Contains(s, "Content-Security-Policy") {
		s = scriptHash.ReplaceAllString(s, " ")
	}
	for _, v := range candidate.FindAllString(s, -1) {
		if highEntropy(v) {
			return "high-entropy string"
		}
	}
	return ""
}
func dotenv(file string) bool {
	name := strings.ToLower(path.Base(file))
	if name == ".env" {
		return true
	}
	if !strings.HasPrefix(name, ".env.") {
		return false
	}
	for _, s := range []string{".example", ".sample", ".template", ".dist"} {
		if strings.HasSuffix(name, s) {
			return false
		}
	}
	return true
}

// Git writes one quoted or unquoted destination header before the first hunk.
// A line of source can itself start with "++", so only parse headers outside hunks.
func dest(header string) (string, error) {
	s := strings.TrimSuffix(strings.TrimPrefix(header, "+++ "), "\t")
	if strings.HasPrefix(s, `"`) {
		u, e := strconv.Unquote(s)
		if e != nil {
			return "", errors.New("invalid Git pathname")
		}
		s = u
	}
	if !strings.HasPrefix(s, "b/") {
		return "", errors.New("unexpected Git destination header")
	}
	return s[2:], nil
}

func scan(src io.Reader, r *Report) error {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	file := ""
	n := 0
	inHunk := false
	oldLeft, newLeft := 0, 0
	count := func(v string) (int, error) {
		if v == "" {
			return 1, nil
		}
		return strconv.Atoi(v)
	}
	for sc.Scan() {
		s := sc.Text()
		if inHunk && (strings.HasPrefix(s, "diff --git ") || strings.HasPrefix(s, "@@ ")) && (oldLeft != 0 || newLeft != 0) {
			return errors.New("incomplete Git hunk")
		}
		switch {
		case strings.HasPrefix(s, "diff --git "):
			file = ""
			inHunk = false
		case !inHunk && strings.HasPrefix(s, "Binary files "):
			r.Binary++
		case !inHunk && strings.HasPrefix(s, "+++ "):
			var e error
			if s == "+++ /dev/null" {
				file = "/dev/null"
				continue
			}
			file, e = dest(s)
			if e != nil {
				return e
			}
		case strings.HasPrefix(s, "@@ "):
			m := chunk.FindStringSubmatch(s)
			if file == "" || m == nil {
				return errors.New("unrecognized Git hunk")
			}
			var e error
			oldLeft, e = count(m[1])
			if e != nil {
				return errors.New("invalid old line count")
			}
			newLeft, e = count(m[3])
			if e != nil {
				return errors.New("invalid new line count")
			}
			n, e = strconv.Atoi(m[2])
			if e != nil {
				return errors.New("invalid line number")
			}
			inHunk = true
		case inHunk && strings.HasPrefix(s, "+"):
			newLeft--
			r.Added++
			if label := classify(s[1:]); label != "" {
				r.add(file, n, label)
			}
			n++
		case inHunk && strings.HasPrefix(s, "-"):
			oldLeft--
		case inHunk && strings.HasPrefix(s, " "):
			oldLeft--
			newLeft--
			n++
		case inHunk && !strings.HasPrefix(s, "\\ "):
			return errors.New("unexpected Git hunk content")
		}
		if oldLeft < 0 || newLeft < 0 {
			return errors.New("Git hunk longer than declared")
		}
	}
	if sc.Err() != nil {
		return fmt.Errorf("could not read staged patch (4 MiB maximum line size): %w", sc.Err())
	}
	if oldLeft != 0 || newLeft != 0 {
		return errors.New("incomplete Git patch")
	}
	return nil
}
