// Package relaytest is the conformance suite every Snare relay passes: the Go relay in-process
// and the Cloudflare Worker under wrangler dev (docs/M25-relay.md §7). It drives the relay only
// over HTTP and expects a fresh relay configured with MaxPerDay and MaxStored below.
package relaytest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/danielguillaumont/snare/internal/relay"
)

// Caps the relay under test must be configured with, small enough to reach.
const (
	MaxPerDay = 5
	MaxStored = 50
)

// Target is a running relay.
type Target struct {
	Base, URLPath, PollPath, Key string
	// ClientIPHeader is the header the relay takes the client address from in this setup
	// (X-Forwarded-For behind a proxy; CF-Connecting-IP on Cloudflare). Empty: the address
	// is only checked to be present.
	ClientIPHeader string
}

type reply struct {
	status int
	ctype  string
	body   string
}

func do(t *testing.T, method, url string, hdr map[string]string, body string) reply {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, resp.Header.Get("Content-Type"), string(b)}
}

func poll(t *testing.T, tg Target, after int64) relay.Batch {
	t.Helper()
	r := do(t, "GET", tg.Base+tg.PollPath+"?after="+strconv.FormatInt(after, 10), map[string]string{"Authorization": "Bearer " + tg.Key}, "")
	if r.status != 200 {
		t.Fatalf("poll: %d %s", r.status, r.body)
	}
	var b relay.Batch
	if err := json.Unmarshal([]byte(r.body), &b); err != nil {
		t.Fatalf("poll body %q: %v", r.body, err)
	}
	return b
}

// Run checks the relay protocol end to end.
func Run(t *testing.T, tg Target) {
	const ip = "203.0.113.9"
	withIP := func(h map[string]string) map[string]string {
		if tg.ClientIPHeader != "" {
			h[tg.ClientIPHeader] = ip
		}
		return h
	}
	honey := tg.Base + tg.URLPath + "q7k2m9x4w8r3t6y1"
	u, err := url.Parse(tg.Base)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Host

	// 1. Every request that isn't an authenticated poll gets the same answer.
	answers := map[string]reply{
		"honey path":        do(t, "GET", honey+"?layer=egress", withIP(map[string]string{"User-Agent": "curl/8.5.0"}), ""),
		"random path":       do(t, "GET", tg.Base+"/wp-login.php", nil, ""),
		"credential header": do(t, "POST", tg.Base+"/v1/charges", withIP(map[string]string{"Authorization": "Bearer stolen-honey-key"}), "SECRETBODY=1"),
		"poll, wrong key":   do(t, "GET", tg.Base+tg.PollPath+"?after=0", map[string]string{"Authorization": "Bearer wrong-key-wrong-key-wrong-key-00"}, ""),
		"poll, no key":      do(t, "GET", tg.Base+tg.PollPath, nil, ""),
		"poll, POST":        do(t, "POST", tg.Base+tg.PollPath, map[string]string{"Authorization": "Bearer " + tg.Key}, ""),
	}
	want := reply{200, "application/json", relay.AnswerBody}
	for _, w := range []string{"snare", "honey", "canary"} { // docs/M25-relay.md §6
		if strings.Contains(strings.ToLower(want.body), w) {
			t.Fatalf("the answer names the trap: %q", want.body)
		}
	}
	for name, r := range answers {
		if r != want {
			t.Errorf("%s: answered %+v, want %+v", name, r, want)
		}
	}

	// 2. The two possible hits are kept, in order, with the request's shape and no body.
	b := poll(t, tg, 0)
	if b.URLPath != tg.URLPath {
		t.Errorf("url_path %q", b.URLPath)
	}
	if len(b.Envelopes) != 2 {
		t.Fatalf("kept %d envelopes, want the honey path and the credential header: %+v", len(b.Envelopes), b.Envelopes)
	}
	h, c := b.Envelopes[0], b.Envelopes[1]
	if h.Method != "GET" || h.Host != host || h.Path != tg.URLPath+"q7k2m9x4w8r3t6y1" || h.Query != "layer=egress" || h.UA != "curl/8.5.0" || h.At.IsZero() {
		t.Errorf("honey path envelope: %+v", h)
	}
	if c.Method != "POST" || c.Path != "/v1/charges" || c.Authorization != "Bearer stolen-honey-key" || c.ID <= h.ID {
		t.Errorf("credential envelope: %+v", c)
	}
	for _, e := range b.Envelopes {
		if tg.ClientIPHeader != "" && e.IP != ip || e.IP == "" {
			t.Errorf("client address %q", e.IP)
		}
	}
	raw := do(t, "GET", tg.Base+tg.PollPath+"?after=0", map[string]string{"Authorization": "Bearer " + tg.Key}, "")
	if strings.Contains(raw.body, "SECRETBODY") || strings.Contains(raw.body, "wrong-key") {
		t.Errorf("a body or a failed poll was recorded: %s", raw.body)
	}

	// 3. The cursor: nothing after the last id.
	if b2 := poll(t, tg, c.ID); len(b2.Envelopes) != 0 {
		t.Errorf("after %d: %+v", c.ID, b2.Envelopes)
	}

	// 4. Long fields are clipped.
	do(t, "GET", tg.Base+tg.URLPath+"long", map[string]string{"User-Agent": strings.Repeat("u", 2000)}, "")
	b = poll(t, tg, c.ID)
	if len(b.Envelopes) != 1 || len(b.Envelopes[0].UA) > relay.MaxUABytes {
		t.Fatalf("clipping: %+v", b.Envelopes)
	}
	last := b.Envelopes[0].ID

	// 5. The daily cap: three were kept today; past MaxPerDay, new ones are counted, not kept.
	for i := 0; i < 4; i++ {
		do(t, "GET", tg.Base+tg.URLPath+"flood"+strconv.Itoa(i), nil, "")
	}
	b = poll(t, tg, last)
	if len(b.Envelopes) != MaxPerDay-3 || b.Dropped != int64(4-(MaxPerDay-3)) {
		t.Errorf("daily cap: kept %d, dropped %d", len(b.Envelopes), b.Dropped)
	}

	// 6. Polling after an id acknowledges it: envelopes up to it are deleted, so a flood
	// can't hold the store until the TTL (docs/M27-hardening.md §2).
	if b0 := poll(t, tg, 0); len(b0.Envelopes) != len(b.Envelopes) || len(b0.Envelopes) > 0 && b0.Envelopes[0].ID <= last {
		t.Errorf("acknowledged envelopes still served: %+v", b0.Envelopes)
	}
	if len(b.Envelopes) > 0 {
		end := b.Envelopes[len(b.Envelopes)-1].ID
		poll(t, tg, end)
		if b0 := poll(t, tg, 0); len(b0.Envelopes) != 0 {
			t.Errorf("after acknowledging %d: %+v", end, b0.Envelopes)
		}
	}

	// 7. A malformed cursor from an authenticated caller is an error, not a silent restart.
	if r := do(t, "GET", tg.Base+tg.PollPath+"?after=x", map[string]string{"Authorization": "Bearer " + tg.Key}, ""); r.status != 400 {
		t.Errorf("after=x: %d", r.status)
	}
}
