// Package listener receives tripwire callbacks over HTTP and DNS.
package listener

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/time/rate"

	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/token"
)

// Recorder is the part of the alert pipeline listeners need.
type Recorder interface {
	Hit(ctx context.Context, m token.Match, channel, sourceIP, detail string) error
}

// HTTP answers every request blandly and records any that carry a valid token in the
// host, path or query. Request bodies are drained (bounded) and never stored: a callback
// may carry stolen data.
type HTTP struct {
	Signer     *token.Signer
	Recorder   Recorder
	Log        *slog.Logger
	TrustProxy bool // take the client IP from X-Forwarded-For (set only behind your own proxy)

	PerIPRate  rate.Limit // requests/second per source IP (default 5)
	PerIPBurst int        // default 20

	limiters limiterTable
}

const maxBody = 64 << 10

func (h *HTTP) allow(ip string) bool {
	r, b := h.PerIPRate, h.PerIPBurst
	if r == 0 {
		r = 5
	}
	if b == 0 {
		b = 20
	}
	return h.limiters.get(limitKey(ip), r, b).Allow()
}

func (h *HTTP) clientIP(r *http.Request) string {
	if h.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			// The last entry was appended by our own proxy; earlier ones are client-controlled.
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := h.clientIP(r)
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxBody))

	if !h.allow(ip) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if err := h.match(r.Context(), incoming{ip: ip, method: r.Method, host: r.Host, path: r.URL.Path,
		rawQuery: r.URL.RawQuery, ua: r.UserAgent(),
		creds: []string{r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"), r.Header.Get("Api-Key")}}); err != nil {
		h.Log.Error("record http hit", "err", err)
	}
	// Same bland answer for hits, misses and forgeries: the toucher learns nothing. It is also
	// the relay's answer, so a relay host can't be told from this listener (docs/M25-relay.md).
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, relay.AnswerBody)
}

// Replay matches a request a relay recorded (docs/M25-relay.md §4) with the same code as a
// live one. Events say via=relay. Relays cap what they keep, so there is no rate limit here.
func (h *HTTP) Replay(ctx context.Context, e relay.Envelope) error {
	return h.match(ctx, incoming{ip: e.IP, method: e.Method, host: e.Host, path: e.Path, rawQuery: e.Query, ua: e.UA,
		creds: []string{e.Authorization, e.XAPIKey, e.APIKey}, via: " via=relay"})
}

// incoming is what the listener matches on: the parts of a request a relay keeps.
type incoming struct {
	ip, method, host, path, rawQuery, ua string
	creds                                []string // credential headers, each scanned on its own
	via                                  string   // appended to the detail line
}

func (h *HTTP) match(ctx context.Context, in incoming) error {
	q, _ := url.ParseQuery(in.rawQuery)
	detail := in.method + " " + in.path + " ua=" + in.ua + callbackContext(q) + in.via
	arrived := arrival(q.Get("layer"), q.Get("session"), q.Get("contain"))
	arrived.Inputs = inputs(q)
	var first error
	// Each field is scanned with its own budget, so padding one can't hide a token in
	// another (docs/M27-hardening.md §1.1).
	urlM, urlHit := h.Signer.MatchFields(in.host, in.path, in.rawQuery)
	if urlHit {
		first = h.Recorder.Hit(WithContext(ctx, arrived), urlM, "http", in.ip, detail)
	}
	// A stolen honey API key arrives in a credential header, usually sent to the honey base
	// URL. Record it as its own hit so the alert says which value was used. Only the fact
	// that a token arrived in a header is stored, never the header itself.
	if m, ok := h.Signer.MatchFields(in.creds...); ok && (!urlHit || m.ID != urlM.ID) {
		used := arrived
		used.Via = "use"
		if err := h.Recorder.Hit(WithContext(ctx, used), m, "http", in.ip, detail+" via=credential-header"); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// contextKeys are the query parameters a Snare component may attach to its own callbacks
// (docs/M6-gateway.md §4): which layer fired, which tool, which agent session, and what
// containment the gateway took (docs/M8-containment.md), and how a hook saw a honey file leave
// through a copy (copy, docs/M33-following-the-file.md §4; "via" is taken: it says how a hit
// arrived, and must not come from the query). The input ledger (in0..in7,
// src0..src7, docs/M9-provenance.md) is validated and stored separately. Nothing else from
// the query is stored.
var contextKeys = []string{"layer", "tool", "session", "contain", "copy"}

// callbackContext renders the allowlisted query parameters as " key=value" pairs, first
// value only, and only values of 1-64 characters from [A-Za-z0-9._-].
func callbackContext(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	var b strings.Builder
	for _, k := range contextKeys {
		if v := q.Get(k); contextValue(v) {
			b.WriteString(" " + k + "=" + v)
		}
	}
	return b.String()
}

func contextValue(v string) bool {
	if len(v) == 0 || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
