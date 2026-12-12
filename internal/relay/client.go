package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrNotAuthorized means the relay gave the stranger's answer to a poll: the poll URL or the
// key is wrong (a relay never says which).
var ErrNotAuthorized = errors.New("the relay answered as it answers strangers: check the relay URL and key")

// Client polls a relay. URL is the relay's origin plus its poll path.
type Client struct {
	URL, Key string
	HTTP     *http.Client
}

// Fetch returns the envelopes after the cursor.
func (c Client) Fetch(ctx context.Context, after int64) (Batch, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.URL+"?after="+strconv.FormatInt(after, 10), nil)
	if err != nil {
		return Batch{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Key)
	resp, err := hc.Do(req)
	if err != nil {
		return Batch{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Batch{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Batch{}, fmt.Errorf("relay: HTTP %d", resp.StatusCode)
	}
	if bytes.Equal(bytes.TrimSpace(body), []byte(AnswerBody)) {
		return Batch{}, ErrNotAuthorized
	}
	var b Batch
	if err := json.Unmarshal(body, &b); err != nil || b.URLPath == "" {
		return Batch{}, fmt.Errorf("relay: not a poll answer: %.80q", body)
	}
	return b, nil
}

// Origin is the relay's public origin from a poll URL: what honey URLs start with.
func Origin(pollURL string) (string, error) {
	u, err := url.Parse(pollURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("relay URL %q: want https://host/<poll path>", pollURL)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("relay URL %q: want https", pollURL)
	}
	if len(strings.TrimPrefix(u.Path, "/")) != 32 {
		return "", fmt.Errorf("relay URL %q: the path must be the relay's poll path, / and 32 hex characters", pollURL)
	}
	return u.Scheme + "://" + u.Host, nil
}
