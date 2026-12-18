package plant

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

// HookOptions configures snare plant hook (docs/M18-agent-hooks.md §2.5).
type HookOptions struct {
	Options
	ConfigPath string
	// NoBlock detects honey values in tool inputs without blocking the call (§2.1).
	NoBlock bool
	// Contain freezes the agent after a blocked call (M8). Off by default.
	Contain bool
	// ProvenanceNames sends each input's path or URL with touches (M9). Off by default.
	ProvenanceNames bool
	// NoExposure turns off the early-warning read (M16).
	NoExposure bool
	// NoReadLog turns off the local read log (docs/M21-trace.md §2.1).
	NoReadLog bool
}

// Hook mints a hook config's tokens (an exposure_signal token and a heartbeat token), fetches
// fingerprints of every tripwire in the tenant under a fresh salt, and writes the config.
func Hook(c GatewayClient, o HookOptions) ([]Entry, error) {
	if o.ConfigPath == "" {
		return nil, errors.New("config path required")
	}
	if _, err := os.Stat(o.ConfigPath); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, o.ConfigPath)
	}
	mt := minter(c, o.Options)
	base := filepath.Base(absOr(o.ConfigPath))
	cfg := gateway.HookConfig{}
	if o.NoBlock {
		off := false
		cfg.Block = &off
	}
	if o.Contain {
		cfg.Contain = &gateway.Contain{At: "exfiltration"}
	}
	cfg.Provenance = provenance(o.ConfigPath, o.ProvenanceNames, o.NoReadLog)
	var entries []Entry
	label := "hook heartbeat: " + base
	r, err := mt.Mint(store.KindHeartbeat, label, "planted by snare plant hook; its touches prove the agent's machine can reach Snare and never alert")
	if err != nil {
		return nil, err
	}
	cfg.Heartbeat = &gateway.Heartbeat{Token: r.Token}
	cfg.CallbackURL, cfg.URLPath = r.CallbackURL, urlPathOf(r)
	entries = append(entries, Entry{Type: "hook", Path: o.ConfigPath, Label: label, Kind: store.KindHeartbeat, TokenID: r.ID, PlantedAt: time.Now().UTC()})
	if !o.NoExposure {
		label := "hook exposure: " + base
		r, err := mt.Mint(store.KindExposure, label, "planted by snare plant hook; touched when a honey value reaches the agent in a tool result: a warning, never an alert on its own")
		if err != nil {
			return nil, err
		}
		cfg.Exposure = &gateway.Exposure{Token: r.Token}
		entries = append(entries, Entry{Type: "hook", Path: o.ConfigPath, Label: label, Kind: store.KindExposure, TokenID: r.ID, PlantedAt: time.Now().UTC()})
	}
	if o.DryRun {
		fmt.Fprintf(o.out(), "--- would write %s (fingerprints are fetched when planting for real) ---\n", o.ConfigPath)
		return entries, nil
	}
	if _, err := fetchHook(c, &cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("hook config: %w (is SNARE_PUBLIC_URL set on the server?)", err)
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return entries, writePrivate(o.ConfigPath, b, false)
}

// UpdateHook rewrites a hook config through fn, keeping the file private and not writing back
// the default paths LoadHookConfig fills in.
func UpdateHook(path string, fn func(*gateway.HookConfig) error) error {
	cfg, err := gateway.LoadHookConfig(path)
	if err != nil {
		return err
	}
	if cfg.StateFile == path+".state" {
		cfg.StateFile = ""
	}
	if cfg.Contain != nil && cfg.Contain.StateFile == path+".frozen" {
		cfg.Contain.StateFile = ""
	}
	if err := fn(&cfg); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return writePrivate(path, b, true)
}

// RefreshHook re-fetches fingerprints for an existing hook config under a new salt, so
// tripwires planted since are recognized. It returns how many tripwires are covered.
func RefreshHook(f Fingerprinter, path string) (int, error) {
	cfg, err := gateway.LoadHookConfig(path)
	if err != nil {
		return 0, err
	}
	// LoadHookConfig filled in default file paths; don't write them back.
	if cfg.StateFile == path+".state" {
		cfg.StateFile = ""
	}
	if cfg.Contain != nil && cfg.Contain.StateFile == path+".frozen" {
		cfg.Contain.StateFile = ""
	}
	n, err := fetchHook(f, &cfg)
	if err != nil {
		return 0, err
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return n, writePrivate(path, b, true)
}

// IsHookConfig reports whether path holds a hook config rather than a gateway config: a
// gateway config always has decoys, a hook config never does.
func IsHookConfig(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	_, decoys := m["decoys"]
	_, cb := m["callback_url"]
	return cb && !decoys
}

func fetchHook(f Fingerprinter, cfg *gateway.HookConfig) (int, error) {
	g := gateway.Config{}
	n, err := fetch(f, &g)
	if err != nil {
		return 0, err
	}
	cfg.Salt, cfg.Fingerprints = g.Salt, g.Fingerprints
	return n, nil
}

// RefreshHoneyFiles sets the hook config's watched honey files from the manifest
// (docs/M32-egress-by-reference.md §2): every repo and corpus file that still holds a tripwire
// the config recognizes, with that tripwire's value for the alert. Guard files are kept. It
// returns how many honey files are watched.
func RefreshHoneyFiles(path, manifest string) (int, error) {
	n := 0
	err := UpdateHook(path, func(c *gateway.HookConfig) error {
		honey, err := HoneyFiles(manifest, *c)
		if err != nil {
			return err
		}
		n = len(honey)
		c.Files = withFiles(c.Files, gateway.FileHoney, honey)
		return nil
	})
	return n, err
}

// HoneyFiles reads the manifest and returns its honey files that hold a tripwire cfg knows.
func HoneyFiles(manifest string, cfg gateway.HookConfig) ([]gateway.WatchedFile, error) {
	b, err := os.ReadFile(manifest)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", manifest, err)
	}
	if len(cfg.Fingerprints) == 0 {
		return nil, nil
	}
	set := token.FingerprintSet{}
	for _, fp := range cfg.Fingerprints {
		set.Add(fp)
	}
	m := token.NewMatcher(cfg.Salt, set)
	seen := map[string]bool{}
	var out []gateway.WatchedFile
	for _, e := range entries {
		if (e.Type != "repo" && e.Type != "corpus") || seen[e.Path] {
			continue
		}
		seen[e.Path] = true
		content, err := os.ReadFile(e.Path)
		if err != nil {
			continue // removed since: nothing to watch
		}
		if body, ok := m.Find(string(content)); ok {
			out = append(out, gateway.WatchedFile{Path: e.Path, Kind: gateway.FileHoney, Token: body, Real: gateway.RealPath(e.Path)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// withFiles replaces the watched files of one kind, keeping the others, in a stable order.
func withFiles(all []gateway.WatchedFile, kind string, files []gateway.WatchedFile) []gateway.WatchedFile {
	var out []gateway.WatchedFile
	for _, f := range all {
		if f.Kind != kind {
			out = append(out, f)
		}
	}
	out = append(out, files...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind > out[j].Kind // honey first
		}
		return out[i].Path < out[j].Path
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// SetGuardFiles replaces the config's watched guard files.
func SetGuardFiles(c *gateway.HookConfig, files []gateway.WatchedFile) {
	c.Files = withFiles(c.Files, gateway.FileGuard, files)
}
