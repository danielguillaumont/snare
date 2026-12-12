package gateway

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendReadRotates(t *testing.T) {
	old := ReadLogMax
	ReadLogMax = 300
	defer func() { ReadLogMax = old }()
	p := filepath.Join(t.TempDir(), "gw.reads.jsonl")
	for i := 0; i < 6; i++ {
		if err := AppendRead(p, ReadEntry{At: time.Unix(int64(i), 0).UTC(), Session: "s1", Tool: "read_file", FP: "0123456789abcdef", N: i}); err != nil {
			t.Fatal(err)
		}
	}
	cur, _ := os.ReadFile(p)
	prev, err := os.ReadFile(p + ".1")
	if err != nil || len(cur) == 0 {
		t.Fatalf("not rotated: %v", err)
	}
	if n := strings.Count(string(cur), "\n") + strings.Count(string(prev), "\n"); n > 6 || n < 4 {
		t.Fatalf("%d lines kept", n)
	}
	if AppendRead("", ReadEntry{}) != nil {
		t.Fatal("empty path must be a no-op")
	}
}

func TestReadLogPathAndGitHubSource(t *testing.T) {
	if got := ReadLogPath("/x/claude-code-hook.json"); got != "/x/claude-code-hook.reads.jsonl" {
		t.Fatal(got)
	}
	for cmd, want := range map[string]string{
		"gh issue view 42 --json body -q .body": "github:issue/42",
		"cd repo && gh pr view #7":              "github:pr/7",
		"GH_PAGER= gh issue view 1234":          "github:issue/1234",
		"gh issue comment 42 --body hi":         "",
		"ls -la":                                "",
	} {
		if got := GitHubSource(cmd); got != want {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
}

// Every session's reads are logged, touch or not, with source names kept locally even
// when names are off for the server.
func TestHookWritesTheReadLog(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "hook.reads.jsonl")
	h := &Hook{Cfg: HookConfig{CallbackURL: "http://127.0.0.1:1", URLPath: "/c/", Salt: "s", StateFile: filepath.Join(dir, "hook.json.state"),
		Provenance: &Provenance{ReadLog: log}}}
	for _, ev := range []string{
		`{"session_id":"a1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"gh issue view 42"},"tool_response":{"stdout":"issue body","stderr":""}}`,
		`{"session_id":"b2","hook_event_name":"PostToolUse","tool_name":"Read","tool_input":{"file_path":"/w/README.md"},"tool_response":{"type":"text","file":{"filePath":"/w/README.md","content":"# hi"}}}`,
	} {
		h.Handle(t.Context(), []byte(ev))
	}
	// Held in the state file, not yet in the log: one file write per run, not two.
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("log written before %d reads: %v", readFlushN, err)
	}
	got := PendingReads(log)
	if len(got) != 2 || got[0].Src != "github:issue/42" || got[0].FP != InputFingerprint("issue body") || got[0].Session != "cc-a1" ||
		got[1].Src != "/w/README.md" || got[1].Session != "cc-b2" {
		t.Fatalf("%+v", got)
	}
	// The 32nd read moves them all to the log, in order.
	for i := 2; i < readFlushN; i++ {
		h.Handle(t.Context(), []byte(`{"session_id":"c3","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"x`+strings.Repeat("y", i)+`","stderr":""}}`))
	}
	if p := PendingReads(log); len(p) != 0 {
		t.Fatalf("%d still held", len(p))
	}
	f, err := os.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []ReadEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e ReadEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, e)
	}
	if len(lines) != readFlushN || lines[0].Session != "cc-a1" {
		t.Fatalf("%d lines, first %+v", len(lines), lines[0])
	}
	b, _ := os.ReadFile(log)
	st, _ := os.ReadFile(h.Cfg.StateFile)
	if strings.Contains(string(b)+string(st), "issue body") {
		t.Fatal("content in the read log or state")
	}
}

// The gateway's writer never blocks a result and writes everything queued on Close.
func TestReadLogWriter(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gw.reads.jsonl")
	w := newReadLogWriter(p)
	for i := 0; i < 100; i++ {
		w.Add(ReadEntry{Session: "s1", FP: "0123456789abcdef", N: i})
	}
	w.Close()
	b, _ := os.ReadFile(p)
	if n := strings.Count(string(b), "\n"); n != 100 {
		t.Fatalf("%d lines", n)
	}
}

// BenchmarkHookPost: a PostToolUse with and without the read log (docs/M21-trace.md §3).
func BenchmarkHookPost(b *testing.B) {
	ev := []byte(`{"session_id":"a1","hook_event_name":"PostToolUse","tool_name":"Read","tool_input":{"file_path":"/w/README.md"},"tool_response":{"type":"text","file":{"filePath":"/w/README.md","content":"` + strings.Repeat("lorem ipsum ", 400) + `"}}}`)
	for _, on := range []bool{false, true} {
		name := "read-log-off"
		if on {
			name = "read-log-on"
		}
		b.Run(name, func(b *testing.B) {
			dir := b.TempDir()
			h := &Hook{Cfg: HookConfig{CallbackURL: "http://127.0.0.1:1", URLPath: "/c/", Salt: "s", StateFile: filepath.Join(dir, "state.json"), Provenance: &Provenance{}}}
			if on {
				h.Cfg.Provenance.ReadLog = filepath.Join(dir, "hook.reads.jsonl")
			}
			for i := 0; i < b.N; i++ {
				h.Handle(b.Context(), ev)
			}
		})
	}
}
