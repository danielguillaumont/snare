package pinlog

import (
	"math"
	"strings"
	"testing"
)

func TestStats(t *testing.T) {
	es := []Entry{
		entry("files", "1.0.0", "read", "a"), entry("files", "1.0.0", "write", "b"),
		entry("files", "1.1.0", "read", "a"), entry("files", "1.1.0", "write", "b"), // no change
		entry("files", "1.2.0", "read", "c"), entry("files", "1.2.0", "grep", "d"), // read changed, write removed, grep added
	}
	runs := []Run{
		{Date: "2026-12-12", Package: "npm:@example/files", Server: "files"},
		{Date: "2026-12-13", Package: "npm:@example/files", Server: "files"},
		{Date: "2026-12-13", Package: "npm:@example/files", Error: "timeout"},
		{Date: "2026-12-12", Package: "npm:needs-key", Error: "API key required"},
	}
	st := Stats(es, runs)
	if len(st) != 2 {
		t.Fatalf("%+v", st)
	}
	f := st[0]
	if f.Package != "npm:@example/files" || f.Days != 2 || f.RunsOK != 2 || f.Runs != 3 || f.Versions != 3 || f.Bumps != 2 ||
		f.DefinitionBumps != 1 || f.Added != 1 || f.Removed != 1 || f.Changed != 1 {
		t.Fatalf("%+v", f)
	}
	md := StatsMarkdown(st, len(es), "2026-12-12", "2026-12-13")
	for _, want := range []string{"1 of 2 tried", "1 of 2 (50%", "| `npm:needs-key` |", "| 2/3 |"} {
		if !strings.Contains(md, want) {
			t.Errorf("lacks %q:\n%s", want, md)
		}
	}
}

func TestWilson(t *testing.T) {
	// Reference values: 50 of 100 gives 40.4–59.6%; 0 of 10 gives 0–27.8%.
	for _, c := range []struct {
		k, n   int
		lo, hi float64
	}{{50, 100, 0.4038, 0.5962}, {0, 10, 0, 0.2775}} {
		lo, hi := Wilson(c.k, c.n)
		if math.Abs(lo-c.lo) > 0.001 || math.Abs(hi-c.hi) > 0.001 {
			t.Errorf("%d/%d: %.4f–%.4f", c.k, c.n, lo, hi)
		}
	}
}
