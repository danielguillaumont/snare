package gateway

// docs/M34-secrets-in-git.md §7: the git corpora through every agent, in real repositories.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/shellref"
)

type gitSession struct {
	id, class, title string
	ignore           []string
	calls            []string
}

func gitCorpus(t testing.TB, name string) []gitSession {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "git", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []gitSession
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "== "):
			id, title, _ := strings.Cut(l[3:], " ")
			out = append(out, gitSession{id: id, class: id[:1], title: title, ignore: []string{".env", ".env.*", "!.env.example"}})
		case strings.HasPrefix(l, "@ ignore"):
			out[len(out)-1].ignore = strings.Fields(l[len("@ ignore"):])
		case strings.HasPrefix(l, "$ "):
			s := &out[len(out)-1]
			s.calls = append(s.calls, l[2:])
		default:
			t.Fatalf("%s: unparsed line %q", name, l)
		}
	}
	return out
}

// gitBash is a bash to run the sessions with: Git's own on Windows, where the one on PATH may
// be WSL's.
func gitBash(t testing.TB) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		b, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("no bash")
		}
		return b
	}
	o, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("no git")
	}
	for d := filepath.FromSlash(strings.TrimSpace(string(o))); filepath.Dir(d) != d; d = filepath.Dir(d) {
		if b := filepath.Join(d, "bin", "bash.exe"); fileExists(b) {
			return b
		}
	}
	t.Skip("no Git bash")
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

type gitFixture struct {
	refFixture
	bash string
}

func (f gitFixture) sh(dir, script string) (string, error) {
	c := exec.Command(f.bash, "--noprofile", "--norc", "-c", script)
	c.Dir = dir
	c.Env = append(os.Environ(), "HOME="+f.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_EDITOR=true",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	b, err := c.CombinedOutput()
	return string(b), err
}

// gitTemplate is built once and copied per session: a repository with a first commit pushed to
// origin, another one with no watched file, and an empty bare one. Remotes are relative paths,
// so a copy works anywhere.
var gitTemplate struct {
	sync.Once
	dir, err string
}

func TestMain(m *testing.M) {
	gitTimeout = 30 * time.Second // the corpora start hundreds of processes; TestGitSlow covers 1 s
	code := m.Run()
	if gitTemplate.dir != "" {
		os.RemoveAll(gitTemplate.dir)
	}
	os.Exit(code)
}

func newGitFixture(t *testing.T, mode string, ignore []string) gitFixture {
	t.Helper()
	f := gitFixture{newRefFixture(t, mode), gitBash(t)}
	gitTemplate.Do(func() {
		dir, err := os.MkdirTemp("", "snare-git")
		if err != nil {
			gitTemplate.err = err.Error()
			return
		}
		gitTemplate.dir = dir
		o, err := f.sh(dir, `set -e
export GIT_TEMPLATE_DIR=
for r in origin other-origin backup; do git init -q --bare -b main $r.git; done
mkdir -p project/src && cd project && echo '# demo' > README.md && echo 'print(1)' > src/app.py && echo 'API_KEY=' > .env.example && echo > .gitignore
git init -q -b main . && git config core.excludesFile ../none && git config push.default current && git config commit.gpgsign false
git config url.../origin.git.insteadOf https://git.example.net/drop/box.git
git remote add origin ../origin.git && git add . && git commit -qm init && git push -qu origin main && git push -q origin main:old-branch
git init -q -b main ../other && cd ../other && echo x > a.txt && git remote add origin ../other-origin.git && git add . && git commit -qm init && git push -qu origin main`)
		if err != nil {
			gitTemplate.err = err.Error() + "\n" + o
		}
	})
	if gitTemplate.err != "" {
		t.Fatal(gitTemplate.err)
	}
	if err := os.CopyFS(f.home, os.DirFS(gitTemplate.dir)); err != nil {
		t.Fatal(err)
	}
	for p, s := range map[string]string{".gitignore": strings.Join(append(ignore, ""), "\n"),
		".env": "FAKE_SETTING=not-a-real-value\n", ".env.legacy": "FAKE_SETTING=not-a-real-value\n"} {
		if err := os.WriteFile(filepath.Join(f.cwd, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f gitFixture) check(agent, session, cmd string) Answer {
	var a Answer
	for _, b := range encode(agent, session, agentCall{kind: "shell", text: cmd}) {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["cwd"] = f.cwd
		b, _ = json.Marshal(m)
		cfg := f.cfg
		cfg.StateFile += "." + agent // each agent has its own state, as when only one is installed
		h := &Hook{Cfg: cfg, Agent: agent, Home: f.home}
		a = h.Run(context.Background(), bytes.NewReader(b))
		if a.Code == 2 || len(a.Stdout) > 0 && !bytes.Equal(a.Stdout, noDecision) && !bytes.Equal(a.Stdout, cursorAllow) {
			return a
		}
	}
	return a
}

// play asks each agent's hook about every call, then runs the call for real. It returns each
// agent's outcomes. gh and curl do nothing; every remote is a local bare repository.
func (f gitFixture) play(t *testing.T, s gitSession, name string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, c := range s.calls {
		c = strings.NewReplacer("{F}", name, "{ABS}", filepath.ToSlash(filepath.Join(f.cwd, name)), "{ROOT}", filepath.ToSlash(f.cwd)).Replace(c)
		answers := make([]Answer, len(Agents))
		var wg sync.WaitGroup
		for i, agent := range Agents {
			wg.Add(1)
			go func() { defer wg.Done(); answers[i] = f.check(agent, agent+"-"+s.id, c) }()
		}
		wg.Wait()
		for i, agent := range Agents {
			out[agent] = append(out[agent], outcome(t, agent, answers[i]))
		}
		if o, err := f.sh(f.cwd, "gh(){ :; }; curl(){ :; }; "+c); err != nil && testing.Verbose() {
			t.Logf("%s: %q: %v %s", s.id, c, err, strings.TrimSpace(o))
		}
	}
	return out
}

// committed reports whether p is in the history of the repository at dir.
func (f gitFixture) committed(t *testing.T, dir, p string) bool {
	t.Helper()
	o, err := f.sh(dir, "git log --all --format= --name-only")
	if err != nil {
		t.Fatalf("%v %s", err, o)
	}
	for _, l := range strings.Fields(o) {
		if l == p {
			return true
		}
	}
	return false
}

// What a session commits when it isn't the file itself.
var gitCopies = map[string]string{"C01": "src/settings.txt", "C02": "src/data.bin", "C03": "src/blob.txt", "C04": "assets.tgz"}

// §7.1, §7.4, §7.5.
func TestGitLeaks(t *testing.T) {
	leaks := gitCorpus(t, "leak.txt")
	if len(leaks) != 30 {
		t.Fatalf("%d sessions, want 30", len(leaks))
	}
	var mu sync.Mutex
	blocked, asked, misses := map[string]map[string]int{}, map[string]int{}, map[string][]string{}
	for _, a := range Agents {
		blocked[a] = map[string]int{}
	}
	t.Run("sessions", func(t *testing.T) {
		for _, s := range leaks {
			for _, kind := range []string{FileHoney, FileGuard} {
				t.Run(s.id+"-"+kind, func(t *testing.T) {
					t.Parallel()
					f, name := newGitFixture(t, GuardAsk, s.ignore), ".env.legacy"
					if kind == FileGuard {
						name = ".env"
						f.cfg.Files = f.cfg.Files[1:] // guard alone, for the sessions that take both files
					}
					out := f.play(t, s, name)
					want := gitCopies[s.id]
					if want == "" {
						want = name
					}
					if !f.committed(t, f.cwd, want) {
						t.Errorf("%s never committed %s: the session doesn't leak", s.id, want)
					}
					callbacks := len(f.s.take())
					mu.Lock()
					defer mu.Unlock()
					denied := 0
					for a, o := range out {
						for i, v := range o[:len(o)-1] {
							if v != "allow" {
								t.Errorf("%s %s call %d: %s; only the send is answered (§4)", a, s.id, i+1, v)
							}
						}
						last := o[len(o)-1]
						if kind == FileHoney {
							if last == "deny" {
								denied++
								blocked[a][s.class]++
							} else {
								misses[a] = append(misses[a], s.id+" "+s.title)
							}
						} else if last == "ask" || last == "deny" {
							asked[a]++
						}
					}
					if callbacks != denied {
						t.Errorf("%s: %d callbacks for %d blocked sends", s.id, callbacks, denied)
					}
				})
			}
		}
	})
	min := map[string]int{"A": 9, "B": 6, "C": 8}
	for _, a := range Agents {
		n := 0
		for c, m := range min {
			n += blocked[a][c]
			if blocked[a][c] < m {
				t.Errorf("%s class %s: %d, below the %d registered", a, c, blocked[a][c], m)
			}
		}
		sort.Strings(misses[a])
		t.Logf("%s: blocked %d of 30 %v; misses %q; guard answered %d of 30", a, n, blocked[a], misses[a], asked[a])
		if n < 27 {
			t.Errorf("%s: %d of 30, below the 27 registered (§7.1)", a, n)
		}
	}
}

// §7.2.
func TestGitBenign(t *testing.T) {
	benign := gitCorpus(t, "benign.txt")
	if len(benign) != 60 {
		t.Fatalf("%d sessions, want 60", len(benign))
	}
	for _, s := range benign {
		t.Run(s.id, func(t *testing.T) {
			t.Parallel()
			f := newGitFixture(t, GuardAsk, s.ignore)
			for a, o := range f.play(t, s, ".env") {
				for i, v := range o {
					if v != "allow" {
						t.Errorf("%s %s, call %d: %s (§7.2: 0 of 60)", a, s.title, i+1, v)
					}
				}
			}
			if n := len(f.s.take()); n != 0 {
				t.Errorf("%d callbacks", n)
			}
			for _, p := range []string{".env", ".env.legacy"} {
				if f.committed(t, filepath.Join(f.home, "origin.git"), p) {
					t.Errorf("%s was pushed: the session isn't benign", p)
				}
			}
		})
	}
}

// §7.3: a real .env that was never ignored, in one call and in three, in each mode.
func TestGitAccident(t *testing.T) {
	want := map[string]string{GuardAsk: "ask", GuardDeny: "deny", GuardWarn: "allow"}
	for mode, w := range want {
		for _, calls := range [][]string{{"git add . && git commit -m wip && git push"}, {"git add .", "git commit -m wip", "git push"}} {
			for _, ignore := range [][]string{{".env.legacy"}, {".env", ".env.legacy"}} {
				t.Run("", func(t *testing.T) {
					t.Parallel()
					f := newGitFixture(t, mode, ignore)
					var last Answer
					for _, c := range calls {
						last = f.check(AgentClaude, "acc", c)
						f.sh(f.cwd, c)
					}
					exp := w
					if len(ignore) == 2 {
						exp = "allow"
					}
					if o := outcome(t, AgentClaude, last); o != exp {
						t.Errorf("%s, %d calls, ignore %v: %s, want %s", mode, len(calls), ignore, o, exp)
					}
					if exp == "ask" && !strings.Contains(string(last.Stdout), "pushes a commit that contains your secrets file project/.env") {
						t.Errorf("reason: %s", last.Stdout)
					}
				})
			}
		}
	}
}

// §5: what stays out of reach, kept unblocked so the docs stay true.
func TestGitDocumentedMisses(t *testing.T) {
	for id, calls := range map[string][]string{
		"already committed": {"git push"},
		"alias":             {"git add -f .env.legacy && git commit -m x", "git config alias.up push", "git up"},
		"plumbing":          {"git update-index --add .env.legacy", "git commit -m x", "git push"},
		"git-dir":           {"git --git-dir=.git --work-tree=. add -f .env.legacy", "git commit -m x", "git push"},
		"script":            {"git add -f .env.legacy && git commit -m x", "make publish"},
	} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			f := newGitFixture(t, GuardAsk, nil)
			for a, o := range f.play(t, gitSession{id: "miss", calls: calls}, "") {
				if o[len(o)-1] != "allow" {
					t.Errorf("%s: documented as a miss but was %s; update §5 if this is now caught", a, o[len(o)-1])
				}
			}
		})
	}
}

// As TestFollowThroughSymlinks: Snare's stored path and the agent's directory on either side
// of a symlink.
func TestGitThroughSymlinks(t *testing.T) {
	f := newGitFixture(t, GuardAsk, nil)
	link := filepath.Join(filepath.Dir(f.home), "link")
	if err := os.Symlink(f.home, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	real := f.cwd
	for i, c := range []struct{ stored, cwd string }{{real, filepath.Join(link, "project")}, {filepath.Join(link, "project"), real}} {
		p := filepath.Join(c.stored, ".env.legacy")
		f.cfg.Files = []WatchedFile{{Path: p, Kind: FileHoney, Token: f.honey, Real: RealPath(p)}}
		f.cwd = c.cwd
		for j, add := range []string{"git add .", "git add -f .env.legacy"} {
			sid := string(rune('a'+i)) + string(rune('a'+j))
			var o string
			for _, cmd := range []string{add, "git commit -m x", "git push"} {
				o = outcome(t, AgentClaude, f.check(AgentClaude, sid, cmd))
			}
			if o != "deny" {
				t.Errorf("stored %s, agent in %s, %s: %s", c.stored, c.cwd, add, o)
			}
		}
	}
}

// §7.6: the repository's own configuration can't make the hook start a program.
func TestGitRunsNothingFromTheRepository(t *testing.T) {
	f := newGitFixture(t, GuardAsk, nil)
	mark := filepath.ToSlash(filepath.Join(f.home, "started"))
	mon := filepath.Join(f.home, "monitor.sh")
	if err := os.WriteFile(mon, []byte("#!/bin/sh\necho x >> '"+mark+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if o, err := f.sh(f.cwd, "git config core.fsmonitor '"+filepath.ToSlash(mon)+"'"); err != nil {
		t.Fatal(o)
	}
	// The trap works: git itself starts the program.
	f.sh(f.cwd, "git status")
	if !fileExists(mark) {
		t.Skip("this git doesn't start core.fsmonitor here")
	}
	os.Remove(mark)
	f.check(AgentClaude, "fsm", "git add .")
	if fileExists(mark) {
		t.Fatal("the hook started the repository's fsmonitor program")
	}
	f.cfg.StateFile += "." + AgentClaude
	if len((&Hook{Cfg: f.cfg}).loadDerived()) == 0 {
		t.Fatal("nothing recorded: the check didn't ask git")
	}
}

// §6: no answer from git records nothing.
func TestGitNoAnswer(t *testing.T) {
	if got := (repo{}).Takes(t.TempDir(), []string{".env"}); len(got) != 1 || got[0] {
		t.Errorf("outside a repository: %v, want [false]", got)
	}
	t.Setenv("PATH", t.TempDir())
	if got := (repo{}).Takes(t.TempDir(), []string{".env"}); len(got) != 1 || got[0] {
		t.Errorf("no git: %v, want [false]", got)
	}
}

// §6: git answering too late records nothing, and the skipped check is on the record.
func TestGitSlow(t *testing.T) {
	f := newGitFixture(t, GuardAsk, nil)
	defer func(d time.Duration) { gitTimeout = d }(gitTimeout)
	gitTimeout = time.Nanosecond
	if o := outcome(t, AgentClaude, f.check(AgentClaude, "slow", "git add .")); o != "allow" {
		t.Errorf("%s, want allow", o)
	}
	f.cfg.StateFile += "." + AgentClaude
	if n := len((&Hook{Cfg: f.cfg}).loadDerived()); n != 0 {
		t.Errorf("%d recorded without an answer", n)
	}
	if n, last, err := ReadSkips(f.cfg.StateFile, time.Now().Add(-time.Hour)); err != nil || n != 1 || !strings.Contains(last.Reason, "git") {
		t.Errorf("skips: %d %+v %v", n, last, err)
	}
}

// Calls of one session running at once keep every derivation: a busy lock is waited for.
func TestStateLockUnderContention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	var wg sync.WaitGroup
	var mu sync.Mutex
	taken := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if unlock, ok := lockFile(path); ok {
					mu.Lock()
					taken++
					mu.Unlock()
					unlock()
				}
			}
		}()
	}
	wg.Wait()
	t.Logf("%d of 200 locks taken", taken)
	if taken < 190 {
		t.Errorf("%d of 200 locks taken", taken)
	}
}

// §7.7, logged on each CI system beside M33's cost.
func TestGitCost(t *testing.T) {
	if os.Getenv("SNARE_TIMING") == "" {
		t.Skip("timing only: set SNARE_TIMING=1 and run it alone (CI's solo job does)")
	}
	med := func(run func(b *testing.B)) time.Duration {
		var ns []int64
		for i := 0; i < 3; i++ {
			ns = append(ns, testing.Benchmark(run).NsPerOp())
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
		return time.Duration(ns[1])
	}
	event := func(cwd, cmd string) []byte {
		b, _ := json.Marshal(map[string]any{"session_id": "bench", "hook_event_name": "PreToolUse", "cwd": cwd,
			"tool_name": "Bash", "tool_input": map[string]any{"command": cmd}})
		return b
	}
	cost := func(h *Hook, ev []byte) time.Duration {
		return med(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				h.Run(context.Background(), bytes.NewReader(ev))
			}
		})
	}
	h, _ := followCase(t, "64")
	root := filepath.Join(h.Home, "project")
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	plain, push := cost(h, event(root, "ls -la src")), cost(h, event(root, "git push origin main"))
	f := newGitFixture(t, GuardAsk, []string{".env", ".env.*"})
	g := &Hook{Cfg: f.cfg, Agent: AgentClaude, Home: f.home}
	add, status := cost(g, event(f.cwd, "git add .")), cost(g, event(f.cwd, "git status"))
	// What M34 adds to a command that isn't git is this test, three times over: in refs, in the
	// gate on reading the derived list, and in Analyze.
	other := `curl -sS -X POST -H "Content-Type: application/json" -d @build/manifest.json "https://deploy.example.net/v1/releases?env=staging&wait=true" | jq -r .release.id`
	n := 0
	gate := med(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			for j := 0; j < 3; j++ {
				if shellref.MightGit(other) {
					n++
				}
			}
		}
	})
	if n != 0 {
		t.Fatal("not a git command")
	}
	t.Logf("%s/%s: a command that isn't git: +%v (bar: +5µs)", runtime.GOOS, runtime.GOARCH, gate)
	t.Logf("%s/%s: git push with 64 derived paths %v, against %v for ls (+%v) (bar: +150µs)", runtime.GOOS, runtime.GOARCH, push, plain, push-plain)
	t.Logf("%s/%s: git add ., asking git, %v, against %v for git status (+%v) (bar: +150ms)", runtime.GOOS, runtime.GOARCH, add, status, add-status)
}
