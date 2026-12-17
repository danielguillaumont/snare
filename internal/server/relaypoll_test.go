package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/listener"
	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

// flaky fails its first n hits, then records.
type flaky struct {
	mu   sync.Mutex
	fail int
	ids  []string
}

func (f *flaky) Hit(_ context.Context, m token.Match, _, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		return errors.New("database is locked")
	}
	f.ids = append(f.ids, m.ID)
	return nil
}

// docs/M27-hardening.md §2: a hit whose replay fails is retried, not skipped by the cursor;
// after maxReplayTries it is skipped, and that is counted.
func TestRelayPollerRetriesFailedReplays(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rcfg := relay.Config{URLPath: "/api/v2/", PollPath: "/" + strings.Repeat("c3", 16), Key: strings.Repeat("r", 40)}
	rst, _ := relay.OpenStore(":memory:")
	defer rst.Close()
	rsrv, _ := relay.NewServer(rcfg, rst, nil)
	rh := httptest.NewServer(rsrv)
	defer rh.Close()

	signer, _ := token.NewSigner(bytes.Repeat([]byte{5}, 32))
	tok, id, _ := signer.Mint()
	for _, p := range []string{"/api/v2/" + tok, "/api/v2/not-a-token"} {
		resp, err := http.Get(rh.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "snare.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec := &flaky{fail: 1}
	h := &listener.HTTP{Signer: signer, Recorder: rec, Log: quiet}
	p := &relayPoller{client: relay.Client{URL: rh.URL + rcfg.PollPath, Key: rcfg.Key}, match: h, st: st, log: quiet, stop: make(chan struct{})}

	p.once() // the replay fails: the cursor must not pass it
	if s, _ := st.RelayState(context.Background()); s.Cursor != 0 || s.ReplayFailures != 1 {
		t.Fatalf("after a failed replay: %+v", s)
	}
	p.once()
	if len(rec.ids) != 1 || rec.ids[0] != id {
		t.Fatalf("hit not recorded on retry: %v", rec.ids)
	}
	s, _ := st.RelayState(context.Background())
	if s.Cursor == 0 {
		t.Fatalf("cursor did not advance: %+v", s)
	}

	// A hit that keeps failing is skipped after maxReplayTries, and counted.
	resp, _ := http.Get(rh.URL + "/api/v2/" + tok)
	resp.Body.Close()
	rec.fail = 100
	for i := 0; i < maxReplayTries; i++ {
		p.once()
	}
	s2, _ := st.RelayState(context.Background())
	if s2.Cursor <= s.Cursor || s2.Skipped != 1 {
		t.Fatalf("stuck envelope: %+v", s2)
	}
}

// Drops at the relay reach the user, at most once an hour (docs/M27-hardening.md §2).
func TestRelayDropsNotify(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rcfg := relay.Config{URLPath: "/api/v2/", PollPath: "/" + strings.Repeat("d4", 16), Key: strings.Repeat("r", 40), MaxPerDay: 1}
	rst, _ := relay.OpenStore(":memory:")
	defer rst.Close()
	rsrv, _ := relay.NewServer(rcfg, rst, nil)
	rh := httptest.NewServer(rsrv)
	defer rh.Close()
	hit := func(n int) {
		for i := 0; i < n; i++ {
			if resp, err := http.Get(rh.URL + "/api/v2/x"); err == nil {
				resp.Body.Close()
			}
		}
	}
	st, _ := store.Open(filepath.Join(t.TempDir(), "snare.db"))
	defer st.Close()
	signer, _ := token.NewSigner(bytes.Repeat([]byte{5}, 32))
	var told []int64
	clock := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	p := &relayPoller{client: relay.Client{URL: rh.URL + rcfg.PollPath, Key: rcfg.Key},
		match: &listener.HTTP{Signer: signer, Recorder: &flaky{}, Log: quiet}, st: st, log: quiet,
		notify: func(_ context.Context, n int64) error { told = append(told, n); return nil },
		now:    func() time.Time { return clock }, stop: make(chan struct{})}

	hit(3) // one kept, two dropped
	p.once()
	hit(2)
	clock = clock.Add(10 * time.Minute)
	p.once() // more drops within the hour: no second notification
	clock = clock.Add(time.Hour)
	hit(1)
	p.once()
	if len(told) != 2 || told[0] != 2 || told[1] != 1 {
		t.Fatalf("notifications: %v", told)
	}
}
