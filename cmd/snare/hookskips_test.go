package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
)

func TestStatusShowsSkippedHookChecks(t *testing.T) {
	config := filepath.Join(t.TempDir(), "claude-code-hook.json") // missing: default state path
	var out bytes.Buffer
	hookSkips(config, time.Now(), &out)
	if out.Len() != 0 {
		t.Fatalf("no skips, but printed %q", out.String())
	}
	gateway.RecordSkip(config+".state", "tool input too large to check: blocked")
	gateway.RecordSkip(config+".state", "event is not JSON")
	hookSkips(config, time.Now(), &out)
	if s := out.String(); !strings.Contains(s, "Hook: 2 check(s) skipped") || !strings.Contains(s, "event is not JSON") {
		t.Fatalf("status: %q", s)
	}
}
