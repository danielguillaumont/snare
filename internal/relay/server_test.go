package relay_test

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/relay/relaytest"
)

// The Go relay passes the conformance suite every relay must pass (docs/M25-relay.md §7).
func TestGoRelayConformance(t *testing.T) {
	cfg := relay.Config{URLPath: "/api/v2/", PollPath: "/" + strings.Repeat("0f", 16), Key: strings.Repeat("k", 32),
		MaxStored: relaytest.MaxStored, MaxPerDay: relaytest.MaxPerDay, TrustProxy: true}
	st, err := relay.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := relay.NewServer(cfg, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	defer hs.Close()
	relaytest.Run(t, relaytest.Target{Base: hs.URL, URLPath: cfg.URLPath, PollPath: cfg.PollPath, Key: cfg.Key,
		ClientIPHeader: "X-Forwarded-For"})
}

// The Cloudflare Worker passes the same suite under wrangler dev (CI job relay-worker). Set
// SNARE_RELAY_TARGET to its address and SNARE_RELAY_DIR to the snare relay deploy directory.
func TestWorkerConformance(t *testing.T) {
	base, dir := os.Getenv("SNARE_RELAY_TARGET"), os.Getenv("SNARE_RELAY_DIR")
	if base == "" || dir == "" {
		t.Skip("set SNARE_RELAY_TARGET and SNARE_RELAY_DIR to test a running Worker")
	}
	pp, err := relay.PollPathOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, relay.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	toml, _ := os.ReadFile(filepath.Join(dir, "wrangler.toml"))
	m := regexp.MustCompile(`(?m)^URL_PATH = "([^"]+)"`).FindSubmatch(toml)
	if m == nil {
		t.Fatal("no URL_PATH in wrangler.toml")
	}
	relaytest.Run(t, relaytest.Target{Base: base, URLPath: string(m[1]), PollPath: pp, Key: strings.TrimSpace(string(key))})
}
