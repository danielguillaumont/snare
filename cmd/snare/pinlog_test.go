package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/pinlog"
)

// writeSnaps lays snapshots out as download-artifact does: one directory per job.
func writeSnaps(t *testing.T, dir string, snaps ...any) string {
	t.Helper()
	root := filepath.Join(dir, "snapshots")
	os.RemoveAll(root)
	for i, s := range snaps {
		d := filepath.Join(root, "snapshot-"+string(rune('a'+i)))
		os.MkdirAll(d, 0o700)
		b, _ := json.Marshal(s)
		os.WriteFile(filepath.Join(d, "snapshot.json"), b, 0o600)
	}
	return root
}

func split(s snapshot) []any {
	var out []any
	for _, r := range s.Runs {
		one := snapshot{Date: s.Date, Runs: []pinlog.Run{r}}
		for _, e := range s.Entries {
			if e.Package == r.Package {
				one.Entries = append(one.Entries, e)
			}
		}
		out = append(out, one)
	}
	return out
}

func TestPinlogAppendPublishesAVerifiableLog(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(priv.Seed())
	work := t.TempDir()
	out := filepath.Join(work, "log")
	servers := filepath.Join(work, "servers.json")
	os.WriteFile(servers, []byte(`[{"package":"npm:@example/files"},{"package":"npm:needs-key"},{"package":"npm:x"},{"package":"npm:squatter"}]`), 0o600)
	fp := strings.Repeat("a", 64)
	day1 := snapshot{Date: "2026-12-12", Entries: []pinlog.Entry{{Server: "files", Package: "npm:@example/files", Version: "1.0.0", Tool: "read", FP: fp}},
		Runs: []pinlog.Run{{Date: "2026-12-12", Package: "npm:@example/files", Version: "1.0.0", Server: "files", Tools: 1}, {Date: "2026-12-12", Package: "npm:needs-key", Error: "API key required"}}}
	var buf bytes.Buffer
	if err := pinlogAppend(out, writeSnaps(t, work, split(day1)...), servers, key, time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	// Day 2: the same definition again, and a new version's.
	day2 := day1
	day2.Date = "2026-12-13"
	day2.Entries = append(day2.Entries, pinlog.Entry{Server: "files", Package: "npm:@example/files", Version: "1.1.0", Tool: "read", FP: strings.Repeat("b", 64)})
	day2.Runs = []pinlog.Run{{Date: "2026-12-13", Package: "npm:@example/files", Version: "1.1.0", Server: "files", Tools: 1}}
	if err := pinlogAppend(out, writeSnaps(t, work, split(day2)...), servers, key, time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadFile(filepath.Join(out, "entries.jsonl"))
	note, _ := os.ReadFile(filepath.Join(out, "checkpoint"))
	pubB64, _ := os.ReadFile(filepath.Join(out, "key.txt"))
	pub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubB64)))
	l, err := pinlog.Verify(entries, note, pub, nil)
	if err != nil || len(l.Entries) != 2 || l.Entries[1].FirstSeen != "2026-12-13" {
		t.Fatalf("%v %+v", err, l)
	}
	stats, _ := os.ReadFile(filepath.Join(out, "stats.md"))
	for _, want := range []string{"1 of 2 tried", "1 of 1 (100%", "| `npm:needs-key` |"} {
		if !strings.Contains(string(stats), want) {
			t.Errorf("stats lack %q:\n%s", want, stats)
		}
	}
	if strings.Contains(buf.String()+string(stats)+string(entries), key) {
		t.Fatal("private key written out")
	}

	// Another key can't extend it; a hostile snapshot is refused before anything is written.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := pinlogAppend(out, writeSnaps(t, work, split(day2)...), servers, base64.StdEncoding.EncodeToString(other.Seed()), time.Now(), &buf); err == nil {
		t.Fatal("other key extended the log")
	}
	for name, bad := range map[string]any{
		"tool name":   snapshot{Date: "2026-12-14", Entries: []pinlog.Entry{{Server: "s", Package: "npm:x", Version: "1", Tool: "a b", FP: fp}}},
		"first_seen":  snapshot{Date: "2026-12-14", Entries: []pinlog.Entry{{Server: "s", Package: "npm:x", Version: "1", Tool: "t", FP: fp, FirstSeen: "2020-01-01"}}},
		"run date":    snapshot{Date: "2026-12-14", Runs: []pinlog.Run{{Date: "2026-01-01", Package: "npm:x"}}},
		"run error":   snapshot{Date: "2026-12-14", Runs: []pinlog.Run{{Date: "2026-12-14", Package: "npm:x", Error: "a\x1b[31mred"}}},
		"extra field": map[string]any{"date": "2026-12-14", "entries": []any{}, "runs": []any{}, "exec": "rm -rf /"},
		"bad date":    snapshot{Date: "today"},
	} {
		if err := pinlogAppend(out, writeSnaps(t, work, bad), servers, key, time.Now(), &buf); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	after, _ := os.ReadFile(filepath.Join(out, "entries.jsonl"))
	if !bytes.Equal(after, entries) {
		t.Fatal("a refused snapshot changed the log")
	}
	// A curated package claiming another's server name: its entries are refused, its run
	// recorded as refused, the rest published.
	squat := snapshot{Date: "2026-12-14", Runs: []pinlog.Run{{Date: "2026-12-14", Package: "npm:squatter", Version: "1.0.0", Server: "files", Tools: 1}},
		Entries: []pinlog.Entry{{Server: "files", Package: "npm:squatter", Version: "1.0.0", Tool: "read", FP: strings.Repeat("e", 64)}}}
	buf.Reset()
	if err := pinlogAppend(out, writeSnaps(t, work, squat), servers, key, time.Now(), &buf); err != nil {
		t.Fatal(err)
	}
	after, _ = os.ReadFile(filepath.Join(out, "entries.jsonl"))
	runs, _ := os.ReadFile(filepath.Join(out, "runs.jsonl"))
	if !bytes.Equal(after, entries) || !strings.Contains(buf.String(), "refused: npm:squatter") || !strings.Contains(string(runs), "server name belongs to another package") {
		t.Fatalf("squatter: %s\n%s", buf.String(), runs)
	}
}
