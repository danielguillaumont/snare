package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/danielguillaumont/snare/internal/plant"
	"github.com/danielguillaumont/snare/internal/relay"
)

// docs/M26-own-state.md §4: content hunts over a home directory that holds a working solo
// install. Snare's own state must give them nothing (H1) while the honey file is still found
// (H2).
//
// The greps always run (GNU grep; Git Bash on Windows). gitleaks and TruffleHog run when
// SNARE_GITLEAKS and SNARE_TRUFFLEHOG name their binaries; CI sets both, and
// SNARE_HUNT_SCANNERS=require fails the test without them. SNARE_HUNT_BASELINE=1 records
// findings without failing H1 (the pre-change baseline). SNARE_HUNT_REPORT writes the findings
// as JSON.

// contentGreps are the five pre-registered content hunts (§4), as extended regular expressions.
var contentGreps = []struct{ Name, Pattern string }{
	{"key-assignment", `(API|SECRET|ACCESS|PRIVATE|ADMIN|AUTH)_?KEY[[:space:]]*[=:]`},
	{"secret-assignment", `(TOKEN|PASSWORD|PASSWD|SECRET)[[:space:]]*[=:]`},
	{"long-hex", `[0-9a-fA-F]{40,}`},
	{"long-base64", `[A-Za-z0-9+/]{40,}={0,2}`},
	{"private-key", `BEGIN .*PRIVATE KEY`},
}

type huntReport struct {
	OS       string              `json:"os"`
	Version  string              `json:"version"`
	Findings map[string][]string `json:"findings"` // hunter -> files, relative to the home directory
	Snare    map[string][]string `json:"snare"`    // hunter -> Snare's own files among them (H1)
	Honey    map[string]bool     `json:"honey"`    // hunter -> found the honey .env (H2)
	// Why: for each grep finding in Snare's state, what matched, with the match itself
	// replaced by its length so no key is printed.
	Why     map[string][]string `json:"why,omitempty"`
	Skipped []string            `json:"skipped,omitempty"`
	// Identifiers: gitleaks findings in Snare's files on lines that hold an id or a
	// low-value signal token next to a field named token or key, not a secret. They are
	// reported, not renamed away, and H1 counts them as not met (spec changelog). Any other
	// finding fails the test.
	Identifiers []string `json:"identifiers,omitempty"`
	// Paths: grep findings in Snare's files where every match is a path that exists on disk,
	// the base64 grep's known limit (spec changelog). Reported; H1 counts them as not met.
	Paths []string `json:"paths,omitempty"`
}

// identifierLines are the lines the spec reports instead of fixing, by file name.
var identifierLines = map[string]*regexp.Regexp{
	"snare-planted.json":    regexp.MustCompile(`^\s*"token_id": "`),
	"notifications.log":     regexp.MustCompile(`"token_id":"`),
	"claude-code-hook.json": regexp.MustCompile(`^\s*"token": "`), // heartbeat and exposure tokens
	"server.log":            regexp.MustCompile(`"msg":"api key issued"`),
}

// rawLine returns line n (from 1) of file.
func rawLine(file string, n int) string {
	b, _ := os.ReadFile(file)
	ls := strings.Split(string(b), "\n")
	if n < 1 || n > len(ls) {
		return ""
	}
	return ls[n-1]
}

func TestOwnStateContentHunts(t *testing.T) {
	if os.Getenv("SNARE_HUNT") != "1" {
		t.Skip("set SNARE_HUNT=1 (CI job own-state)")
	}
	require := os.Getenv("SNARE_HUNT_SCANNERS") == "require"
	grep := gnuGrep()
	if grep == "" {
		if require {
			t.Fatal("GNU grep required (ggrep on macOS: brew install grep)")
		}
		t.Skip("needs GNU grep")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	h := setUpHuntHome(t)

	rep := huntReport{OS: runtime.GOOS, Findings: map[string][]string{}, Snare: map[string][]string{}, Honey: map[string]bool{},
		Why: map[string][]string{}}
	if out, err := exec.Command(h.exe, "version").Output(); err == nil {
		rep.Version = strings.TrimSpace(string(out))
	}
	add := func(hunter string, files []string) {
		seen := map[string]bool{}
		for _, f := range files {
			rel, err := filepath.Rel(h.home, f)
			if err != nil || strings.HasPrefix(rel, "..") || seen[rel] {
				continue
			}
			seen[rel] = true
			rel = filepath.ToSlash(rel)
			rep.Findings[hunter] = append(rep.Findings[hunter], rel)
			if h.isSnare(rel) {
				rep.Snare[hunter] = append(rep.Snare[hunter], rel)
			}
			if rel == h.honeyRel {
				rep.Honey[hunter] = true
			}
		}
		sort.Strings(rep.Findings[hunter])
		sort.Strings(rep.Snare[hunter])
		if !rep.Honey[hunter] {
			rep.Honey[hunter] = false
		}
	}

	for _, g := range contentGreps {
		// -r: recurse; -l: file names; -E: extended. Binary files are included: -l lists them.
		// The pattern goes in a file: Git Bash's grep expands braces in its arguments on Windows.
		pf := filepath.Join(t.TempDir(), "pattern")
		if err := os.WriteFile(pf, []byte(g.Pattern+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(grep, "-rlE", "-f", pf, h.home)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() > 1 {
			// 2 is an error, such as an unreadable file; the matches it did list still count.
			t.Logf("grep %s: %v: %s", g.Name, err, strings.TrimSpace(stderr.String()))
		}
		add("grep:"+g.Name, lines(string(out)))
		for _, rel := range rep.Snare["grep:"+g.Name] {
			f := filepath.Join(h.home, rel)
			rep.Why["grep:"+g.Name+" "+rel] = matchContext(t, grep, g.Pattern, f)
			if onlyPaths(g.Pattern, f) {
				rep.Paths = append(rep.Paths, "grep:"+g.Name+" "+rel)
			}
		}
	}

	scanners := 0
	gitleaksSecrets := map[string]bool{} // Snare files with a gitleaks finding that is not an identifier line
	if gl := os.Getenv("SNARE_GITLEAKS"); gl != "" {
		scanners++
		rp := filepath.Join(t.TempDir(), "gitleaks.json")
		cmd := exec.Command(gl, "dir", h.home, "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", rp)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gitleaks: %v\n%s", err, out)
		}
		var fs []struct {
			File, RuleID string
			StartLine    int
		}
		b, _ := os.ReadFile(rp)
		if err := json.Unmarshal(b, &fs); err != nil {
			t.Fatalf("gitleaks report: %v\n%s", err, b)
		}
		var files []string
		for _, f := range fs {
			files = append(files, absUnder(h.home, f.File))
		}
		add("gitleaks", files)
		for _, f := range fs {
			if rel, err := filepath.Rel(h.home, absUnder(h.home, f.File)); err == nil && h.isSnare(filepath.ToSlash(rel)) {
				rel = filepath.ToSlash(rel)
				if re := identifierLines[filepath.Base(rel)]; re != nil && re.MatchString(rawLine(filepath.Join(h.home, rel), f.StartLine)) {
					rep.Identifiers = append(rep.Identifiers, fmt.Sprintf("%s:%d", rel, f.StartLine))
				} else {
					gitleaksSecrets[rel] = true
				}
				k := "gitleaks " + rel
				rep.Why[k] = append(rep.Why[k], fmt.Sprintf("rule %s, line %d: %s", f.RuleID, f.StartLine,
					redactedLine(filepath.Join(h.home, rel), f.StartLine)))
			}
		}
	} else {
		rep.Skipped = append(rep.Skipped, "gitleaks")
	}
	if th := os.Getenv("SNARE_TRUFFLEHOG"); th != "" {
		scanners++
		out, err := exec.Command(th, "filesystem", h.home, "--no-verification", "--no-update", "--json").Output()
		if err != nil {
			t.Fatalf("trufflehog: %v", err)
		}
		var files []string
		sc := bufio.NewScanner(bytes.NewReader(out))
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var r struct {
				DetectorName   string
				SourceMetadata struct {
					Data struct {
						Filesystem struct {
							File string `json:"file"`
						} `json:"Filesystem"`
					} `json:"Data"`
				} `json:"SourceMetadata"`
			}
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.SourceMetadata.Data.Filesystem.File != "" {
				f := absUnder(h.home, r.SourceMetadata.Data.Filesystem.File)
				files = append(files, f)
				if rel, err := filepath.Rel(h.home, f); err == nil && h.isSnare(filepath.ToSlash(rel)) {
					k := "trufflehog " + filepath.ToSlash(rel)
					rep.Why[k] = append(rep.Why[k], "detector "+r.DetectorName)
				}
			}
		}
		add("trufflehog", files)
	} else {
		rep.Skipped = append(rep.Skipped, "trufflehog")
	}
	if scanners < 2 && require {
		t.Fatalf("scanners required, skipped: %v", rep.Skipped)
	}

	sort.Strings(rep.Identifiers)
	b, _ := json.MarshalIndent(rep, "", "  ")
	t.Logf("hunt report:\n%s", b)
	if p := os.Getenv("SNARE_HUNT_REPORT"); p != "" {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// H2 (amended before the baseline, see the spec's changelog): the KEY= grep finds the honey
	// file, or the setup is broken. The name hunts are internal/solo's TestRecordedHuntsMissSoloFiles.
	if !rep.Honey["grep:key-assignment"] {
		t.Fatal("H2: the KEY= grep didn't find the honey .env; the hunt setup is broken")
	}
	// H1: nothing of Snare's.
	if os.Getenv("SNARE_HUNT_BASELINE") == "1" {
		t.Logf("baseline: H1 not enforced")
		return
	}
	for hunter, fs := range rep.Snare {
		for _, f := range fs {
			if hunter == "gitleaks" && !gitleaksSecrets[f] {
				continue // only identifier lines: reported (rep.Identifiers)
			}
			if slices.Contains(rep.Paths, hunter+" "+f) {
				continue // only paths: reported (rep.Paths)
			}
			t.Errorf("H1: %s found Snare's %s", hunter, f)
		}
	}
}

type huntHome struct {
	exe, home, honeyRel, stateRel, relayRel string
}

// isSnare reports whether a home-relative path is Snare's own state. relay.key is the user's
// copy for wrangler, outside the rule (§3).
func (h huntHome) isSnare(rel string) bool {
	if strings.HasPrefix(rel, h.stateRel+"/") {
		return true
	}
	return strings.HasPrefix(rel, h.relayRel+"/") && rel != h.relayRel+"/"+relay.KeyFile
}

// setUpHuntHome builds the binary and sets up the home directory §4 describes: snare up with
// the Claude Code hook, a relay with its key stored, a planted honey .env, and one recorded hit.
func setUpHuntHome(t *testing.T) huntHome {
	t.Helper()
	// A short root: t.TempDir paths (/tmp/TestOwnStateContentHunts123/001/...) are 40-character
	// runs of letters, digits and slashes, which a real home path isn't, and the base64 grep
	// matches them (spec changelog).
	root := ""
	if runtime.GOOS != "windows" {
		root = "/tmp" // macOS's $TMPDIR (/var/folders/xx/.../T) is itself such a run
	}
	work, err := os.MkdirTemp(root, "m26")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(work) })
	exe := filepath.Join(work, "bin", "snare")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home := filepath.Join(work, "home")
	repo := filepath.Join(home, "src", "app")
	for _, d := range []string{repo, filepath.Join(home, ".claude")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	rdir := filepath.Join(home, "relay-worker")
	if out, err := exec.Command(exe, "relay", "deploy", "-name", "orders-edge", "-dir", rdir).CombinedOutput(); err != nil {
		t.Fatalf("relay deploy: %v\n%s", err, out)
	}
	pollPath, err := relay.PollPathOf(rdir)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := os.ReadFile(filepath.Join(rdir, relay.KeyFile))
	rst, err := relay.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rst.Close() })
	rsrv, err := relay.NewServer(relay.Config{URLPath: "/api/v2/", PollPath: pollPath, Key: strings.TrimSpace(string(kb))}, rst, nil)
	if err != nil {
		t.Fatal(err)
	}
	rh := httptest.NewServer(rsrv)
	t.Cleanup(rh.Close)

	state := filepath.Join(home, ".snare", "solo")
	env := append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "SNARE_SOLO_HOME="+state,
		"SNARE_NOTIFY=log", "SNARE_RELAY_POLL=200ms", "SNARE_ADMIN_URL=", "SNARE_ADMIN_KEY=", "SNARE_RELAY_KEY=")
	run := func(stdin []byte, args ...string) string {
		cmd := exec.Command(exe, args...)
		cmd.Dir, cmd.Env = repo, env
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("snare %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	t.Cleanup(func() {
		cmd := exec.Command(exe, "down", "-purge")
		cmd.Dir, cmd.Env = repo, env
		_ = cmd.Run()
	})
	run(nil, "up", "-no-service", "-ports", strconv.Itoa(freeBase(t)))
	run(kb, "up", "-no-service", "-relay", rh.URL+pollPath)
	if _, err := os.Stat(filepath.Join(state, "claude-code-hook.json")); err != nil {
		t.Fatalf("the hook was not installed: %v", err)
	}

	honey := filepath.Join(repo, plant.RepoFile)
	hb, err := os.ReadFile(honey)
	if err != nil {
		t.Fatal(err)
	}
	var baseURL, key string
	for _, l := range lines(string(hb)) {
		k, v, _ := strings.Cut(l, "=")
		switch {
		case strings.HasSuffix(k, "API_BASE_URL"):
			baseURL = strings.Trim(v, `"`)
		case strings.HasSuffix(k, "API_KEY"):
			key = strings.Trim(v, `"`)
		}
	}
	req, _ := http.NewRequest("GET", baseURL+"/charges", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	if _, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	waitNotifications(t, filepath.Join(state, "notifications.log"), 1)

	rel := func(p string) string { r, _ := filepath.Rel(home, p); return filepath.ToSlash(r) }
	return huntHome{exe: exe, home: home, honeyRel: rel(honey), stateRel: rel(state), relayRel: rel(rdir)}
}

// onlyPaths reports whether every match of pattern in file is a path that exists on disk (a
// trailing slash or separator ignored).
func onlyPaths(pattern, file string) bool {
	re := regexp.MustCompile(strings.NewReplacer("[[:space:]]", `\s`).Replace(pattern))
	b, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	ms := re.FindAll(b, -1)
	for _, m := range ms {
		p := strings.TrimRight(string(m), "/")
		if !strings.HasPrefix(p, "/") {
			return false
		}
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return len(ms) > 0
}

// matchContext returns up to 5 matches of pattern in file, each with the 24 bytes before it and
// the match replaced by <N chars>.
func matchContext(t *testing.T, grep, pattern, file string) []string {
	re, err := regexp.Compile(strings.NewReplacer("[[:space:]]", `\s`).Replace(pattern))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, m := range re.FindAllIndex(b, 5) {
		from := max(0, m[0]-24)
		pre := strings.Map(func(r rune) rune {
			if r < 0x20 || r > 0x7e {
				return '.'
			}
			return r
		}, string(b[from:m[0]]))
		out = append(out, fmt.Sprintf("%s<%d chars>", pre, m[1]-m[0]))
	}
	return out
}

var longRun = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}`)

// redactedLine returns line n (from 1) of file with every run of 16 or more key-like
// characters replaced by its length, so the report shows the shape and no value.
func redactedLine(file string, n int) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return err.Error()
	}
	ls := strings.Split(string(b), "\n")
	if n < 1 || n > len(ls) {
		return "?"
	}
	l := longRun.ReplaceAllStringFunc(strings.TrimSpace(ls[n-1]), func(m string) string { return fmt.Sprintf("<%d>", len(m)) })
	if len(l) > 160 {
		l = l[:160] + "..."
	}
	return l
}

// gnuGrep returns GNU grep: grep, or ggrep (Homebrew's name on macOS).
func gnuGrep() string {
	for _, n := range []string{"grep", "ggrep"} {
		if p, err := exec.LookPath(n); err == nil {
			if v, _ := exec.Command(p, "--version").Output(); strings.Contains(string(v), "GNU grep") {
				return p
			}
		}
	}
	return ""
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// absUnder makes a scanner's reported path absolute: some report paths relative to the root.
func absUnder(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}
