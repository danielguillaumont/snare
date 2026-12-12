// Package solo is Snare on one developer's machine (docs/M19-solo-mode.md): a state
// directory, an env file with fresh keys, and a per-user background service.
package solo

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DefaultBasePort is the first of solo mode's three loopback ports: callback, admin,
// dashboard.
const DefaultBasePort = 47801

// Paths are the files in a solo state directory.
//
// Env holds the server's keys. Its name is one no secret hunt recorded in M24 looks for:
// solo.env, the name before 0.12, was on every inventory (docs/M19-solo-mode.md, Snare's own
// keys). LegacyEnv is that old name, read until snare up moves it.
type Paths struct {
	Dir, Env, LegacyEnv, DB, ServerLog, NotifyLog, PID, Manifest, HookConfig string
}

// At returns the paths under dir.
func At(dir string) Paths {
	j := func(n string) string { return filepath.Join(dir, n) }
	return Paths{Dir: dir, Env: j("server.conf"), LegacyEnv: j("solo.env"), DB: j("snare.db"), ServerLog: j("server.log"),
		NotifyLog: j("notifications.log"), PID: j("snare.pid"), Manifest: j("snare-planted.json"),
		HookConfig: j("claude-code-hook.json")}
}

// DefaultDir is ~/.snare/solo.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("no home directory")
	}
	return filepath.Join(home, ".snare", "solo"), nil
}

// Env is the solo env file: SNARE_* variables for snare serve, plus solo's own SNARE_SOLO_*.
type Env map[string]string

// Solo's own settings in the env file. The server ignores them.
const (
	KeyMode      = "SNARE_SOLO_MODE" // service | detached
	KeyViewerKey = "SNARE_SOLO_VIEWER_KEY"
	KeyHooks     = "SNARE_SOLO_HOOKS" // off when snare up ran with -hooks=false
)

// NewEnv returns a fresh env for a state directory: new keys, loopback addresses from base,
// desktop notifications, the M11 probe every 15 minutes. publicURL, if set, replaces the
// loopback callback URL in minted tokens.
func NewEnv(p Paths, base int, publicURL string) Env {
	addr := func(off int) string { return "127.0.0.1:" + strconv.Itoa(base+off) }
	if publicURL == "" {
		publicURL = "http://" + addr(0)
	}
	return Env{
		"SNARE_KEY":            randHex(32),
		"SNARE_ADMIN_KEY":      randHex(24),
		"SNARE_SEAL_KEY":       randHex(32),
		"SNARE_HTTP_ADDR":      addr(0),
		"SNARE_ADMIN_ADDR":     addr(1),
		"SNARE_DASHBOARD_ADDR": addr(2),
		"SNARE_DASHBOARD_DEV":  "1", // http://127.0.0.1; FromEnv refuses it off loopback
		"SNARE_PUBLIC_URL":     publicURL,
		"SNARE_DB":             p.DB,
		"SNARE_HEARTBEAT":      "15m",
		"SNARE_NOTIFY":         "desktop",
		"SNARE_NOTIFY_LOG":     p.NotifyLog,
		"SNARE_LOG":            p.ServerLog,
		"SNARE_PID_FILE":       p.PID,
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// AdminURL is the solo server's admin API.
func (e Env) AdminURL() string { return "http://" + e["SNARE_ADMIN_ADDR"] }

// DashboardURL is the solo server's dashboard.
func (e Env) DashboardURL() string { return "http://" + e["SNARE_DASHBOARD_ADDR"] }

// LoopbackOnly reports whether minted tokens call back to this machine only, so a honey value
// used anywhere else is never seen.
func (e Env) LoopbackOnly() bool {
	u := strings.TrimPrefix(strings.TrimPrefix(e["SNARE_PUBLIC_URL"], "http://"), "https://")
	host := u
	if i := strings.IndexAny(u, ":/"); i >= 0 {
		host = u[:i]
	}
	return host == "127.0.0.1" || host == "localhost" || host == "[::1]" || strings.HasPrefix(host, "127.")
}

// LoadEnv reads an env file: KEY=VALUE lines; blank lines and # comments are skipped. Values
// are taken as written, to the end of the line.
func LoadEnv(path string) (Env, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	e := Env{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("%s:%d: want KEY=VALUE", path, n)
		}
		e[strings.TrimSpace(k)] = v
	}
	return e, sc.Err()
}

// ReadEnv reads the state directory's env file: Env, or else LegacyEnv. It returns the path it
// read, with the keys stored in the database filled in (docs/M26-own-state.md §3).
func ReadEnv(p Paths) (Env, string, error) {
	e, err := LoadEnv(p.Env)
	from := p.Env
	if errors.Is(err, os.ErrNotExist) && p.LegacyEnv != "" {
		if le, lerr := LoadEnv(p.LegacyEnv); !errors.Is(lerr, os.ErrNotExist) {
			e, from, err = le, p.LegacyEnv, lerr
		}
	}
	if err != nil {
		return e, from, err
	}
	return e, from, FillSecrets(e)
}

// MoveLegacyEnv moves LegacyEnv to Env, owner-only. When both exist, Env is kept and LegacyEnv
// removed. It reports whether LegacyEnv existed. A service that names LegacyEnv must be
// installed again: runUp does that.
func MoveLegacyEnv(p Paths) (bool, error) {
	if p.LegacyEnv == "" {
		return false, nil
	}
	old, err := LoadEnv(p.LegacyEnv)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if _, err := os.Stat(p.Env); errors.Is(err, os.ErrNotExist) {
		if err := old.Write(p.Env); err != nil {
			return true, err
		}
	} else if err != nil {
		return true, err
	}
	return true, os.Remove(p.LegacyEnv)
}

// Write writes the env file as it is, readable by the owner only. Solo mode uses Save, which
// keeps the keys out of it.
func (e Env) Write(path string) error {
	keys := make([]string, 0, len(e))
	for k := range e {
		if strings.ContainsAny(k, "=\n") || strings.Contains(e[k], "\n") {
			return fmt.Errorf("env %s: newline or '=' in key, or newline in value", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteString("# Snare solo mode (docs/M19-solo-mode.md). Holds signing and admin keys: keep it private.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, e[k])
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Apply sets the env's variables in this process, for snare serve -env. Variables already
// set to a non-empty value win, so a one-off override needs no edit of the file.
func (e Env) Apply() error {
	for k, v := range e {
		if os.Getenv(k) != "" {
			continue
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}
