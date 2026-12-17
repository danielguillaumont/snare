// Package relay is solo mode's public callback (docs/M25-relay.md): a request recorder the user
// deploys in their own account. It holds no signing key. It keeps the shape of requests that
// could be tripwire hits, and the laptop polls them and matches them itself.
package relay

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// AnswerBody is what the relay, and Snare's own listener, answer to every request that isn't an
// authenticated poll: hits, misses, forgeries and probes alike.
const AnswerBody = `{"status":"ok"}`

// Field caps (docs/M25-relay.md §3).
const (
	MaxRequestBytes = 2048 // method, host, path and query together
	MaxUABytes      = 256
	MaxAuthBytes    = 1024 // the three credential headers together
)

// Protocol defaults (docs/M25-relay.md §3).
const (
	DefaultMaxStored = 2000
	DefaultMaxPerDay = 1000
	// DefaultMaxPerSource caps what one client address (an IPv6 /64) can have stored per day,
	// so one sender can't use the whole daily cap (docs/M27-hardening.md §2).
	DefaultMaxPerSource = 100
	TTL                 = 7 * 24 * time.Hour
	MaxBatch            = 500
	MinKeyLen           = 32
)

// Envelope is one recorded request.
type Envelope struct {
	ID            int64     `json:"id"`
	At            time.Time `json:"at"`
	IP            string    `json:"ip"`
	Method        string    `json:"method"`
	Host          string    `json:"host"`
	Path          string    `json:"path"`
	Query         string    `json:"query,omitempty"`
	UA            string    `json:"ua,omitempty"`
	Authorization string    `json:"authorization,omitempty"`
	XAPIKey       string    `json:"x_api_key,omitempty"`
	APIKey        string    `json:"api_key,omitempty"`
}

// Batch is a poll's answer.
type Batch struct {
	URLPath   string     `json:"url_path"`
	Dropped   int64      `json:"dropped"`
	Envelopes []Envelope `json:"envelopes"`
}

// Config is a relay's settings.
type Config struct {
	URLPath  string // the path minted honey URLs start with, e.g. /api/v2/
	PollPath string // "/" + 32 hex characters, generated at deploy time
	Key      string // the poll key

	MaxStored, MaxPerDay, MaxPerSource int  // zero: the defaults
	TrustProxy                         bool // take the client address from the last X-Forwarded-For entry
}

// Validate checks the settings a relay can't work safely without.
func (c Config) Validate() error {
	if len(c.URLPath) < 3 || !strings.HasPrefix(c.URLPath, "/") || !strings.HasSuffix(c.URLPath, "/") {
		return errors.New("relay: the URL path must start and end with / and not be / alone, e.g. /api/v2/")
	}
	p := strings.TrimPrefix(c.PollPath, "/")
	if len(p) != 32 || len(c.PollPath) != 33 {
		return errors.New("relay: the poll path must be / and 32 hex characters")
	}
	if _, err := hex.DecodeString(p); err != nil {
		return errors.New("relay: the poll path must be / and 32 hex characters")
	}
	if len(c.Key) < MinKeyLen {
		return errors.New("relay: the key must be at least 32 characters")
	}
	return nil
}

// Keep reports whether a request could be a hit: under the URL path, or carrying a credential
// header a stolen honey key would arrive in. Everything else is answered and dropped.
func Keep(path, urlPath string, h http.Header) bool {
	return strings.HasPrefix(path, urlPath) ||
		h.Get("Authorization") != "" || h.Get("X-Api-Key") != "" || h.Get("Api-Key") != ""
}

// Clip applies the field caps: the query is cut first, then the path; credential headers are
// cut in order.
func Clip(e Envelope) Envelope {
	e.Method = cut(e.Method, 16)
	e.Host = cut(e.Host, 255)
	room := MaxRequestBytes - len(e.Method) - len(e.Host)
	e.Path = cut(e.Path, room)
	e.Query = cut(e.Query, room-len(e.Path))
	e.UA = cut(e.UA, MaxUABytes)
	room = MaxAuthBytes
	for _, f := range []*string{&e.Authorization, &e.XAPIKey, &e.APIKey} {
		*f = cut(*f, room)
		room -= len(*f)
	}
	return e
}

// SourceKey is the address a per-source cap counts: IPv4 as is, IPv6 by its /64.
func SourceKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() || a.Is4In6() {
		return ip
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

func cut(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) > n {
		return s[:n]
	}
	return s
}
