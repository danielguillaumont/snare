package pinlog

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// DefaultURL is where the log is published (docs/M22-pin-log.md §2.1).
const DefaultURL = "https://danielguillaumont.github.io/snare/pinlog/"

// PublicKey is the log's Ed25519 key, base64; also published as key.txt next to the log.
// Planting turns the check on with it (docs/M22-pin-log.md §2.4).
const PublicKey = "iEcMyaXMQHHg9LZACLzo3iCxFPbv+b5FMjYjt7KepfU="

// RefreshAfter is how old the cache may get before a background fetch.
const RefreshAfter = 24 * time.Hour

const maxDownload = 64 << 20

// Client keeps a verified copy of the log for a gateway: loaded from a cache, refreshed in
// the background, never waited on.
type Client struct {
	URL   string
	Pub   ed25519.PublicKey
	Cache string
	HTTP  *http.Client

	mu  sync.RWMutex
	ix  *Index
	cp  *Checkpoint
	err error
}

type cacheFile struct {
	Fetched    time.Time `json:"fetched"`
	Checkpoint string    `json:"checkpoint"`
	Entries    string    `json:"entries"`
}

// NewClient builds a client from a gateway config's fields.
func NewClient(url, pubB64, cache string) (*Client, error) {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("pin log: public_key must be a base64 Ed25519 key")
	}
	if url == "" {
		url = DefaultURL
	}
	if !strings.HasSuffix(url, "/") {
		url += "/"
	}
	return &Client{URL: url, Pub: pub, Cache: cache, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

// Load reads the cache, verifying it again. It returns whether the cache needs a refresh.
func (c *Client) Load() (stale bool) {
	b, err := os.ReadFile(c.Cache)
	if err != nil {
		return true
	}
	var cf cacheFile
	if json.Unmarshal(b, &cf) != nil {
		return true
	}
	l, err := Verify([]byte(cf.Entries), []byte(cf.Checkpoint), c.Pub, nil)
	if err != nil {
		c.setErr(fmt.Errorf("cached pin log: %w", err))
		return true
	}
	c.set(l)
	return time.Since(cf.Fetched) > RefreshAfter
}

// Refresh fetches the log, verifies it, checks it only grew since the copy held, and
// replaces the cache. On any failure the copy held stays in use.
func (c *Client) Refresh(ctx context.Context) error {
	note, err := c.get(ctx, "checkpoint")
	if err != nil {
		return c.setErr(err)
	}
	entries, err := c.get(ctx, "entries.jsonl")
	if err != nil {
		return c.setErr(err)
	}
	c.mu.RLock()
	prev := c.cp
	c.mu.RUnlock()
	l, err := Verify(entries, note, c.Pub, prev)
	if err != nil {
		return c.setErr(fmt.Errorf("pin log from %s: %w", c.URL, err))
	}
	c.set(l)
	if c.Cache != "" {
		b, _ := json.Marshal(cacheFile{Fetched: time.Now().UTC(), Checkpoint: string(note), Entries: string(entries)})
		tmp := c.Cache + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err == nil {
			_ = os.Rename(tmp, c.Cache)
		}
	}
	return nil
}

func (c *Client) get(ctx context.Context, name string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.URL+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s%s: %s", c.URL, name, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDownload))
}

func (c *Client) set(l *Log) {
	c.mu.Lock()
	c.ix, c.cp, c.err = l.Index(), &l.Checkpoint, nil
	c.mu.Unlock()
}

func (c *Client) setErr(err error) error {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
	return err
}

// Err is the last load or refresh error, if any.
func (c *Client) Err() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.err
}

// Size is the number of entries held; 0 when no verified log is held.
func (c *Client) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cp == nil {
		return 0
	}
	return c.cp.Size
}

// Check implements the gateway's lookup: "listed", "unlisted" or "" (docs/M22-pin-log.md §2.4).
func (c *Client) Check(server, tool, fp string) string {
	c.mu.RLock()
	ix := c.ix
	c.mu.RUnlock()
	return string(ix.Check(server, tool, fp))
}
