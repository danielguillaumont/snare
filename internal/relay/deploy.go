package relay

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed worker/core.js worker/worker.js
var workerFiles embed.FS

// URLPaths are ordinary API prefixes a deploy picks from: nothing Snare-specific (M3a).
var URLPaths = []string{"/api/v1/", "/api/v2/", "/v1/", "/v2/", "/api/"}

// Words a relay's name must not contain: they would mark every honey URL as a trap.
var tellWords = []string{"snare", "honey", "canary", "trap", "decoy"}

// CheckHost refuses a relay host that names the trap.
func CheckHost(host string) error {
	for _, w := range tellWords {
		if strings.Contains(strings.ToLower(host), w) {
			return fmt.Errorf("relay host %q contains %q: honey URLs would announce themselves", host, w)
		}
	}
	return nil
}

var workerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// CheckName refuses names that are invalid for a Worker or that give the trap away.
func CheckName(name string) error {
	if !workerName.MatchString(name) {
		return fmt.Errorf("name %q: use lowercase letters, digits and dashes", name)
	}
	for _, w := range tellWords {
		if strings.Contains(strings.ToLower(name), w) {
			return fmt.Errorf("name %q contains %q: honey URLs would announce themselves; pick an ordinary service name", name, w)
		}
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// NewConfig returns fresh relay settings: a random poll path, a URL path from URLPaths, a key.
func NewConfig() Config {
	i, _ := rand.Int(rand.Reader, big.NewInt(int64(len(URLPaths))))
	return Config{URLPath: URLPaths[i.Int64()], PollPath: "/" + randHex(16), Key: randHex(32)}
}

// KeyFile is where deploy and rotate keep the relay key, owner-only, so it can be piped into
// wrangler and snare up and never typed on a command line.
const KeyFile = "relay.key"

// WriteWorker writes a deployable Worker for cfg into dir: the code, wrangler.toml and the key.
func WriteWorker(dir, name string, cfg Config) error {
	if err := CheckName(name); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "wrangler.toml")); err == nil {
		return errors.New(dir + " already has a wrangler.toml: use snare relay rotate there, or another -dir")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []string{"core.js", "worker.js"} {
		b, err := workerFiles.ReadFile("worker/" + f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			return err
		}
	}
	toml := fmt.Sprintf(`# A request recorder for Snare solo mode (docs/M25-relay.md). The poll key is a secret:
#   npx wrangler secret put RELAY_KEY < relay.key
name = %q
main = "worker.js"
compatibility_date = "2025-04-01"
workers_dev = true

[vars]
URL_PATH = %q
POLL_PATH = %q

[[durable_objects.bindings]]
name = "RELAY"
class_name = "RelayStore"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["RelayStore"]
`, name, cfg.URLPath, cfg.PollPath)
	if err := os.WriteFile(filepath.Join(dir, "wrangler.toml"), []byte(toml), 0o644); err != nil {
		return err
	}
	return WriteKey(dir, cfg.Key)
}

// WriteKey replaces dir's relay.key, owner-only.
func WriteKey(dir, key string) error {
	tmp := filepath.Join(dir, KeyFile+".tmp")
	if err := os.WriteFile(tmp, []byte(key+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, KeyFile))
}

var pollPathRE = regexp.MustCompile(`(?m)^POLL_PATH = "(/[0-9a-f]{32})"`)

// PollPathOf reads the poll path from a deploy directory's wrangler.toml.
func PollPathOf(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "wrangler.toml"))
	if err != nil {
		return "", err
	}
	m := pollPathRE.FindSubmatch(b)
	if m == nil {
		return "", errors.New("wrangler.toml has no POLL_PATH: was it written by snare relay deploy?")
	}
	return string(m[1]), nil
}
