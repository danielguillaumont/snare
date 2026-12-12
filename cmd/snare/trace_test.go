package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDiscoverReadLogs(t *testing.T) {
	d := t.TempDir()
	for _, f := range []string{"gw.reads.jsonl", "claude-code-hook.json.state", "other.json"} {
		os.WriteFile(filepath.Join(d, f), []byte("{}"), 0o600)
	}
	got := discoverReadLogs([]string{d, d})
	want := []string{filepath.Join(d, "gw.reads.jsonl"), filepath.Join(d, "claude-code-hook.reads.jsonl")}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
