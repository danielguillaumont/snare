package pinlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type served struct {
	mu            sync.Mutex
	entries, note []byte
}

func (s *served) set(l *Log, priv ed25519.PrivateKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries, s.note = l.EntriesFile(), l.Head(time.Now()).Sign(priv)
}

func (s *served) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/pinlog/checkpoint":
		w.Write(s.note)
	case "/pinlog/entries.jsonl":
		w.Write(s.entries)
	default:
		http.NotFound(w, r)
	}
}

func TestClientFetchCacheAndRewrite(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	l := &Log{}
	l.Append([]Entry{entry("files", "1.0.0", "read", "a")}, "2026-12-12")
	s := &served{}
	s.set(l, priv)
	ts := httptest.NewServer(s)
	defer ts.Close()
	cache := filepath.Join(t.TempDir(), "gw.json.pinlog")
	c, err := NewClient(ts.URL+"/pinlog", base64.StdEncoding.EncodeToString(pub), cache)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Load() || c.Check("files", "read", strings.Repeat("a", 64)) != "" {
		t.Fatal("no cache yet: must be stale and know nothing")
	}
	if err := c.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.Check("files", "read", strings.Repeat("a", 64)) != "listed" || c.Check("files", "read", strings.Repeat("b", 64)) != "unlisted" {
		t.Fatal("lookup")
	}
	// A new gateway process starts from the cache, offline.
	c2, _ := NewClient("http://127.0.0.1:1/", base64.StdEncoding.EncodeToString(pub), cache)
	if c2.Load() || c2.Size() != 1 {
		t.Fatal("cache not loaded or wrongly stale")
	}
	// The log is rewritten under the same key: the held copy stays, the rewrite is refused.
	rw := &Log{}
	rw.Append([]Entry{entry("files", "1.0.0", "read", "f"), entry("files", "1.1.0", "read", "a")}, "2026-12-12")
	s.set(rw, priv)
	if err := c.Refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("rewrite: %v", err)
	}
	if c.Check("files", "read", strings.Repeat("f", 64)) != "unlisted" || c.Err() == nil {
		t.Fatal("rewritten log in use")
	}
	// Growth is accepted.
	l.Append([]Entry{entry("files", "1.1.0", "read", "c")}, "2026-12-13")
	s.set(l, priv)
	if err := c.Refresh(t.Context()); err != nil || c.Check("files", "read", strings.Repeat("c", 64)) != "listed" {
		t.Fatal(err)
	}
	if _, err := NewClient("", "not-a-key", ""); err == nil {
		t.Fatal("bad key accepted")
	}
}
