package server

// End to end for docs/M25-relay.md §4: a real server polling a real Go relay. A honey URL used
// at the relay becomes an event and a notification; a forged one doesn't; the heartbeat
// travels through the relay; local components keep calling the local listener; a stopped
// relay shows as unhealthy.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/listener"
	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

func TestRelayEndToEnd(t *testing.T) {
	rcfg := relay.Config{URLPath: "/api/v2/", PollPath: "/" + strings.Repeat("a1", 16), Key: strings.Repeat("r", 40)}
	rst, err := relay.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer rst.Close()
	rsrv, err := relay.NewServer(rcfg, rst, nil)
	if err != nil {
		t.Fatal(err)
	}
	rh := httptest.NewServer(rsrv)
	defer rh.Close()

	notes := filepath.Join(t.TempDir(), "notifications.log")
	cfg := Config{
		Key:        bytes.Repeat([]byte{12}, 32),
		AdminKey:   []byte("test-admin-key-0123456789abcdef"),
		HTTPAddr:   "127.0.0.1:0",
		AdminAddr:  "127.0.0.1:0",
		PublicURL:  rh.URL,
		URLPath:    rcfg.URLPath,
		DBPath:     filepath.Join(t.TempDir(), "snare.db"),
		Heartbeat:  time.Hour, // one probe at start, through the relay
		Notify:     "log",
		NotifyLog:  notes,
		RelayURL:   rh.URL + rcfg.PollPath,
		RelayKey:   rcfg.Key,
		RelayEvery: 100 * time.Millisecond,
	}
	s, err := Start(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(context.Background())
	c := &admin.Client{BaseURL: "http://" + s.AdminAddr, Key: string(cfg.AdminKey)}

	m, err := c.Mint("honey_credential", "honey key, orders-api", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.URL, rh.URL+rcfg.URLPath) {
		t.Fatalf("minted URL %q doesn't call the relay", m.URL)
	}
	for _, w := range []string{"snare", "honey", "canary"} { // docs/M25-relay.md §6
		if strings.Contains(strings.ToLower(m.URL), w) {
			t.Fatalf("minted URL %q contains %q", m.URL, w)
		}
	}
	if m.CallbackURL != "http://"+s.HTTPAddr {
		t.Fatalf("local components would call %q, not the local listener", m.CallbackURL)
	}

	// The thief, elsewhere, uses the key against the honey base URL; and a forgery.
	req, _ := http.NewRequest("GET", rh.URL+rcfg.URLPath+"v1/charges", nil)
	req.Header.Set("Authorization", "Bearer "+m.Token)
	if _, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	if _, err := http.Get(rh.URL + rcfg.URLPath + "snr" + strings.Repeat("b", 32)); err != nil {
		t.Fatal(err)
	}

	var evs []store.Event
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if evs, err = c.Events("", 100); err != nil {
			t.Fatal(err)
		}
		if len(evs) > 0 {
			break
		}
	}
	if len(evs) != 1 || evs[0].TokenID != m.ID || !strings.Contains(evs[0].Detail, "via=relay") || evs[0].SourceIP != "127.0.0.1" {
		t.Fatalf("events: %+v", evs)
	}

	// The notification says the touch came from off this machine.
	var b []byte
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if b, _ = os.ReadFile(notes); len(b) > 0 {
			break
		}
	}
	if !strings.Contains(string(b), "off this machine") {
		t.Fatalf("notification: %s", b)
	}

	// The start-up heartbeat went out through the relay and came back through the poller.
	hb, err := c.Heartbeats()
	if err != nil {
		t.Fatal(err)
	}
	var http0 bool
	for _, h := range hb {
		http0 = http0 || h.Channel == store.BeatHTTP && h.State == store.BeatOK
	}
	if !http0 {
		t.Fatalf("heartbeats: %+v", hb)
	}

	st, err := c.Relay()
	if err != nil || !st.Configured || !st.Healthy || st.Cursor == 0 || st.Dropped != 0 || st.Host != strings.TrimPrefix(rh.URL, "http://") {
		t.Fatalf("relay status: %+v %v", st, err)
	}

	// The relay goes away: the status says so within a few polls.
	rh.Close()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if st, _ = c.Relay(); !st.Healthy {
			break
		}
	}
	if st.Healthy || st.LastError == "" {
		t.Fatalf("relay down, status: %+v", st)
	}
}

// Pointing the server at another relay starts the cursor over: the new relay's ids are its own.
func TestRelayCursorResetsForANewRelay(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.SaveRelayState(ctx, store.RelayState{Source: "https://old.example/" + strings.Repeat("0", 32), Cursor: 900}); err != nil {
		t.Fatal(err)
	}
	rcfg := relay.Config{URLPath: "/v1/", PollPath: "/" + strings.Repeat("b2", 16), Key: strings.Repeat("n", 40)}
	rst, _ := relay.OpenStore(":memory:")
	defer rst.Close()
	rsrv, _ := relay.NewServer(rcfg, rst, nil)
	rh := httptest.NewServer(rsrv)
	defer rh.Close()
	if _, err := http.Get(rh.URL + "/v1/anything"); err != nil {
		t.Fatal(err)
	}
	p := &relayPoller{client: relay.Client{URL: rh.URL + rcfg.PollPath, Key: rcfg.Key}, match: &listener.HTTP{Signer: mustSigner(t), Recorder: nopRecorder{}},
		st: st, log: slog.New(slog.NewTextHandler(io.Discard, nil)), stop: make(chan struct{})}
	p.once()
	got, _ := st.RelayState(ctx)
	if got.Source != rh.URL+rcfg.PollPath || got.Cursor != 1 {
		t.Fatalf("state after switching relays: %+v", got)
	}
}

func mustSigner(t *testing.T) *token.Signer {
	t.Helper()
	s, err := token.NewSigner(bytes.Repeat([]byte{13}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type nopRecorder struct{}

func (nopRecorder) Hit(context.Context, token.Match, string, string, string) error { return nil }
