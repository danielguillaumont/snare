package store

import (
	"testing"
	"time"
)

// docs/M23-dogfood.md §2.2: BeforeID pages past the list limit, newest first, without gaps.
func TestEventsBeforeCursor(t *testing.T) {
	h := newHitter(t)
	v := h.s.Tenant(DefaultTenant)
	if err := v.CreateToken(h.ctx, Token{ID: "exp", Kind: KindExposure, Label: "x"}); err != nil {
		t.Fatal(err)
	}
	const n = 1203
	for i := 0; i < n; i++ {
		if _, _, _, _, err := h.s.RecordHit(h.ctx, Event{TokenID: "exp", Channel: "http", SourceIP: "198.51.100.1", At: h.t0.Add(time.Duration(i) * time.Second)}, false); err != nil {
			t.Fatal(err)
		}
	}
	seen, before := map[int64]bool{}, int64(0)
	for pages := 0; ; pages++ {
		evs, err := v.ListEventsFiltered(h.ctx, EventFilter{BeforeID: before}, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 0 {
			if pages != 2 {
				t.Fatalf("%d pages, want 2", pages)
			}
			break
		}
		for i, e := range evs {
			if seen[e.ID] || (i > 0 && e.ID >= evs[i-1].ID) {
				t.Fatalf("event %d repeated or out of order", e.ID)
			}
			seen[e.ID] = true
		}
		before = evs[len(evs)-1].ID
	}
	if len(seen) != n {
		t.Fatalf("%d events, want %d", len(seen), n)
	}
}
