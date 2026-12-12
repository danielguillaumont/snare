package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/noise"
	"github.com/danielguillaumont/snare/internal/store"
)

// fakeEvents serves events newest first, honouring BeforeID, at most 1000 per page.
type fakeEvents struct {
	evs    []store.Event // newest first
	toks   []store.Token
	ignore bool // an old server that ignores the cursor
	calls  int
}

func (f *fakeEvents) EventsFiltered(fl store.EventFilter, limit int) ([]store.Event, error) {
	f.calls++
	var out []store.Event
	for _, e := range f.evs {
		if (fl.BeforeID == 0 || f.ignore || e.ID < fl.BeforeID) && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeEvents) Tokens() ([]store.Token, error) { return f.toks, nil }

func TestRunNoise(t *testing.T) {
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	f := &fakeEvents{toks: []store.Token{{ID: "exp", Kind: store.KindExposure, Label: "hook honey: .env.legacy"}}}
	// 2,500 warnings, one a minute back from now: about 42 hours, so all inside a 30-day window.
	for i := 0; i < 2500; i++ {
		f.evs = append(f.evs, store.Event{ID: int64(5000 - i), TokenID: "exp", Warning: true, Session: "s1", At: now.Add(-time.Duration(i) * time.Minute), Status: store.StatusAcknowledged})
	}
	f.evs = append(f.evs, store.Event{ID: 1, TokenID: "exp", Warning: true, At: now.AddDate(0, 0, -45)}) // outside, stops paging
	dir := t.TempDir()
	logPath := filepath.Join(dir, "gw.reads.jsonl")
	var lines bytes.Buffer
	for i := 0; i < 400; i++ {
		b, _ := json.Marshal(gateway.ReadEntry{At: now.Add(-time.Duration(i) * 6 * time.Minute), Session: "s1", Tool: "Read", FP: "ab", N: 3})
		lines.Write(append(b, '\n'))
	}
	os.WriteFile(logPath, lines.Bytes(), 0o600)
	report := filepath.Join(dir, "noise.md")
	var out bytes.Buffer
	o := noiseOptions{Days: 30, Reads: []string{logPath}, Report: report, Final: true, Now: now, Loc: time.UTC}
	if err := runNoise(f, o, &out); err != nil {
		t.Fatal(err)
	}
	if f.calls != 3 || !strings.Contains(out.String(), "2500 warnings, 0 alerts over 400 tool results") {
		t.Fatalf("%d calls: %s", f.calls, out.String())
	}
	md, _ := os.ReadFile(report)
	if !strings.Contains(string(md), "2026-12-01 to 2026-12-30") || !strings.Contains(string(md), "1 of 1 (100%") {
		t.Fatalf("report:\n%s", md)
	}

	// -final refuses an untriaged warning.
	f.evs[10].Status = store.StatusOpen
	if err := runNoise(f, o, &out); !errors.Is(err, noise.ErrNotFinal) {
		t.Fatalf("final: %v", err)
	}
	// An old server that ignores the cursor is caught, not looped on.
	f.ignore = true
	if err := runNoise(f, noiseOptions{Days: 30, Now: now, Loc: time.UTC}, &out); err == nil || !strings.Contains(err.Error(), "before cursor") {
		t.Fatalf("ignored cursor: %v", err)
	}
	if err := runNoise(f, noiseOptions{Days: 0, Now: now, Loc: time.UTC}, &out); err == nil {
		t.Fatal("-days 0 accepted")
	}
}

// The before cursor over HTTP, against a real server (docs/M23-dogfood.md §2.2).
func TestEventsSinceRealServer(t *testing.T) {
	c := startSnare(t)
	tok, err := c.Mint("canary_url", "noise paging", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		resp, err := http.Get(tok.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	var evs []store.Event
	for deadline := time.Now().Add(5 * time.Second); len(evs) < 5 && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		evs, _ = c.Events("", 100)
	}
	if len(evs) != 5 {
		t.Fatalf("%d events", len(evs))
	}
	page, err := c.EventsFiltered(store.EventFilter{BeforeID: evs[1].ID}, 2)
	if err != nil || len(page) != 2 || page[0].ID != evs[2].ID || page[1].ID != evs[3].ID {
		t.Fatalf("page after %d: %+v %v", evs[1].ID, page, err)
	}
	all, err := eventsSince(pagedClient{c, 2}, time.Time{})
	if err != nil || len(all) != 5 {
		t.Fatalf("%d events, %v", len(all), err)
	}
}

// pagedClient forces a small page size, so paging runs against the real server.
type pagedClient struct {
	*admin.Client
	n int
}

func (p pagedClient) EventsFiltered(f store.EventFilter, _ int) ([]store.Event, error) {
	return p.Client.EventsFiltered(f, p.n)
}
