package relay

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestKeep(t *testing.T) {
	h := http.Header{}
	if !Keep("/api/v2/abc", "/api/v2/", h) {
		t.Error("path under the URL path dropped")
	}
	if Keep("/wp-login.php", "/api/v2/", h) || Keep("/api/v20/x", "/api/v2/", h) {
		t.Error("scanner path kept")
	}
	for _, k := range []string{"Authorization", "X-Api-Key", "Api-Key"} {
		h := http.Header{}
		h.Set(k, "x")
		if !Keep("/anything", "/api/v2/", h) {
			t.Errorf("%s not kept", k)
		}
	}
}

func TestClipCapsFields(t *testing.T) {
	e := Clip(Envelope{Method: "GET", Host: "h", Path: "/" + strings.Repeat("p", 3000), Query: strings.Repeat("q", 3000),
		UA: strings.Repeat("u", 1000), Authorization: strings.Repeat("a", 2000), XAPIKey: "k", APIKey: "k"})
	if n := len(e.Method) + len(e.Host) + len(e.Path) + len(e.Query); n > MaxRequestBytes {
		t.Errorf("request fields %d bytes", n)
	}
	if len(e.UA) > MaxUABytes {
		t.Errorf("ua %d", len(e.UA))
	}
	if n := len(e.Authorization) + len(e.XAPIKey) + len(e.APIKey); n > MaxAuthBytes {
		t.Errorf("auth %d", n)
	}
	short := Envelope{Method: "GET", Host: "h", Path: "/p", Query: "a=1", UA: "ua", Authorization: "Bearer x"}
	if Clip(short) != short {
		t.Error("a short envelope was changed")
	}
}

func TestValidConfig(t *testing.T) {
	good := Config{URLPath: "/api/v2/", PollPath: "/" + strings.Repeat("ab", 16), Key: strings.Repeat("k", 32)}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{
		{URLPath: "api/v2/", PollPath: good.PollPath, Key: good.Key},
		{URLPath: "/api/v2", PollPath: good.PollPath, Key: good.Key},
		{URLPath: good.URLPath, PollPath: "/_snare/poll", Key: good.Key},
		{URLPath: good.URLPath, PollPath: good.PollPath, Key: "short"},
		{URLPath: "/", PollPath: good.PollPath, Key: good.Key},
	} {
		if c.Validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func openStore(t *testing.T, c *clock) *Store {
	t.Helper()
	s, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.now = c.now
	return s
}

func TestStoreCursorExpiryAndCaps(t *testing.T) {
	ctx := context.Background()
	c := &clock{time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
	s := openStore(t, c)
	s.MaxStored, s.MaxPerDay = 5, 3

	for i := 0; i < 4; i++ {
		if _, err := s.Add(ctx, Envelope{Path: "/p"}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := s.After(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Envelopes) != 3 || b.Dropped != 1 {
		t.Fatalf("daily cap: %d stored, %d dropped", len(b.Envelopes), b.Dropped)
	}
	if b.Envelopes[0].At.IsZero() || b.Envelopes[0].ID >= b.Envelopes[2].ID {
		t.Fatalf("ids or times: %+v", b.Envelopes)
	}
	last := b.Envelopes[2].ID
	if b2, _ := s.After(ctx, last, 100); len(b2.Envelopes) != 0 {
		t.Fatalf("cursor: %+v", b2.Envelopes)
	}
	if b2, _ := s.After(ctx, b.Envelopes[0].ID, 1); len(b2.Envelopes) != 1 || b2.Envelopes[0].ID != b.Envelopes[1].ID {
		t.Fatalf("limit: %+v", b2.Envelopes)
	}

	// Next day: the daily count resets; the stored cap still applies.
	c.t = c.t.Add(24 * time.Hour)
	for i := 0; i < 3; i++ {
		_, _ = s.Add(ctx, Envelope{Path: "/q"})
	}
	b, _ = s.After(ctx, 0, 100)
	if len(b.Envelopes) != 5 || b.Dropped != 2 {
		t.Fatalf("stored cap: %d stored, %d dropped", len(b.Envelopes), b.Dropped)
	}

	// Seven days after the first ones, they expire; ids are never reused.
	c.t = time.Date(2026, 12, 19, 10, 0, 1, 0, time.UTC)
	b, _ = s.After(ctx, 0, 100)
	if len(b.Envelopes) != 2 {
		t.Fatalf("expiry left %d", len(b.Envelopes))
	}
	c.t = c.t.Add(24 * time.Hour)
	stored, _ := s.Add(ctx, Envelope{Path: "/r"})
	b, _ = s.After(ctx, last, 100)
	if !stored || len(b.Envelopes) != 1 || b.Envelopes[0].ID <= last || b.Envelopes[0].Path != "/r" {
		t.Fatalf("after expiry: %+v", b.Envelopes)
	}
}
