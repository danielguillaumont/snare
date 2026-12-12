package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuarantine(t *testing.T) {
	span := []Span{{Line: 1, Score: 5}}
	p := filepath.Join(t.TempDir(), "T-1.md")
	os.WriteFile(p, []byte("x"), 0o644)
	if _, err := Quarantine(&Candidate{Located: p}, nil); err == nil {
		t.Fatal("quarantined without a span")
	}
	if _, err := Quarantine(&Candidate{Source: "x"}, nil); err == nil {
		t.Fatal("quarantined an unlocated input")
	}
	did, err := Quarantine(&Candidate{Located: p, Spans: span}, nil)
	if err != nil || !strings.Contains(did, "moved") {
		t.Fatal(did, err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file still readable")
	}
	if _, err := os.Stat(p + ".snare-quarantine"); err != nil {
		t.Fatal(err)
	}

	var calls []string
	run := func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}
	if did, err := Quarantine(&Candidate{Located: "github:issue/42", Spans: span}, run); err != nil || did != "labelled issue #42 snare-quarantine" {
		t.Fatal(did, err)
	}
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "gh label create snare-quarantine --force") || calls[1] != "gh issue edit 42 --add-label snare-quarantine" {
		t.Fatalf("%q", calls)
	}
	if _, err := Quarantine(&Candidate{Located: "github:discussion/1", Spans: span}, run); err == nil {
		t.Fatal("odd source accepted")
	}
}
