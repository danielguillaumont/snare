package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/guard"
	"github.com/danielguillaumont/snare/internal/plant"
	"github.com/danielguillaumont/snare/internal/solo"
	"github.com/danielguillaumont/snare/internal/token"
)

// guardCmd is snare guard (docs/M28-guard.md): find this machine's secrets and have the agent
// hook stop tool calls that carry one. Values are never printed or stored.
func guardCmd(args []string) error {
	if len(args) == 0 || (args[0] != "scan" && args[0] != "refresh" && args[0] != "off") {
		return errors.New("usage: snare guard scan|refresh|off [flags] (docs/M28-guard.md)")
	}
	sub := args[0]
	fs := flag.NewFlagSet("guard "+sub, flag.ExitOnError)
	config := fs.String("config", "", "hook config (default: solo mode's)")
	var dirs, files multiFlag
	fs.Var(&dirs, "dir", "a repo whose .env files to guard (repeatable; default: the current directory)")
	fs.Var(&files, "file", "an extra KEY=VALUE file to guard, every key (repeatable)")
	mode := fs.String("mode", gateway.GuardAsk, "ask, deny or warn")
	_ = fs.Parse(args[1:])
	if len(dirs) == 0 {
		if wd, err := os.Getwd(); err == nil {
			dirs = append(dirs, wd)
		}
	}
	home, _ := os.UserHomeDir()
	src := guard.Sources{Home: home, Dirs: dirs, Files: files}
	if sub == "scan" {
		if *config != "" || soloHookConfig() != "" {
			src.Skip = honeySkip(firstNonEmpty(*config, soloHookConfig()))
		}
		return guardScan(src, os.Stdout)
	}
	path := firstNonEmpty(*config, soloHookConfig())
	if path == "" {
		return errors.New("no hook config: run snare up, or pass -config")
	}
	if sub == "off" {
		if err := plant.UpdateHook(path, func(c *gateway.HookConfig) error { c.Guard = nil; plant.SetGuardFiles(c, nil); return nil }); err != nil {
			return err
		}
		fmt.Println("guard off: the hook no longer checks for this machine's secrets")
		return nil
	}
	_, err := armGuard(path, src, *mode, os.Stdout)
	return err
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// soloHookConfig is solo mode's hook config, if there is one.
func soloHookConfig() string {
	dir, err := soloDir()
	if err != nil {
		return ""
	}
	p := solo.At(dir).HookConfig
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// honeySkip leaves Snare's own honey values out: they have their own path, and would hide
// the honey block behind a prompt.
func honeySkip(hookConfig string) func(string) bool {
	cfg, err := gateway.LoadHookConfig(hookConfig)
	if err != nil || len(cfg.Fingerprints) == 0 {
		return nil
	}
	set := token.FingerprintSet{}
	for _, fp := range cfg.Fingerprints {
		set.Add(fp)
	}
	m := token.NewMatcher(cfg.Salt, set)
	return func(v string) bool { _, ok := m.Find(v); return ok }
}

// guardScan prints what would be guarded, by name only.
func guardScan(src guard.Sources, out io.Writer) error {
	secrets, problems := guard.Scan(src)
	_, entries, refused, err := guard.Build(secrets)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d secret(s) would be guarded (names only; values are never shown or stored):\n", len(entries))
	for _, e := range entries {
		fmt.Fprintf(out, "  %s\n", e.Name)
	}
	if len(refused) > 0 {
		fmt.Fprintf(out, "%d not guarded, too guessable to fingerprint safely (move these out of plain files):\n", len(refused))
		for _, r := range refused {
			fmt.Fprintf(out, "  %s (%s)\n", r.Name, r.FP)
		}
	}
	for _, p := range problems {
		fmt.Fprintf(out, "could not read %s: %s\n", p.Path, p.Err)
	}
	return nil
}

// armGuard scans, fingerprints under a fresh salt, and writes the result into the hook config.
func armGuard(hookConfig string, src guard.Sources, mode string, out io.Writer) (int, error) {
	if src.Skip == nil {
		src.Skip = honeySkip(hookConfig)
	}
	secrets, problems := guard.Scan(src)
	salt, entries, refused, err := guard.Build(secrets)
	if err != nil {
		return 0, err
	}
	g := &gateway.Guard{Mode: mode, Salt: salt, Entries: entries, ReadAt: time.Now().UTC()}
	files := guardFiles(secrets, refused, src.Home)
	if err := plant.UpdateHook(hookConfig, func(c *gateway.HookConfig) error {
		c.Guard = g
		plant.SetGuardFiles(c, files)
		return nil
	}); err != nil {
		return 0, err
	}
	fmt.Fprintf(out, "guard       %d secret(s) on this machine; a tool call carrying one: %s (names: snare guard scan)\n", len(entries), mode)
	if len(refused) > 0 {
		fmt.Fprintf(out, "            %d too guessable to fingerprint, not guarded (snare guard scan lists them)\n", len(refused))
	}
	for _, p := range problems {
		fmt.Fprintf(out, "            could not read %s: %s\n", p.Path, p.Err)
	}
	return len(entries), nil
}

// guardStatus prints the guard line of snare status.
func guardStatus(hookConfig string, now time.Time, out io.Writer) {
	cfg, err := gateway.LoadHookConfig(hookConfig)
	if err != nil {
		return
	}
	if cfg.Guard == nil {
		fmt.Fprintln(out, "  Guard: off (snare guard refresh turns it on)")
		return
	}
	fmt.Fprintf(out, "  Guard: %d secret(s), mode %s, read %s ago", len(cfg.Guard.Entries), cfg.Guard.Mode, now.Sub(cfg.Guard.ReadAt).Round(time.Minute))
	if n, last, err := gateway.ReadGuardMatches(cfg.StateFile, now.Add(-24*time.Hour)); err == nil && n > 0 {
		fmt.Fprintf(out, "; %d tool call(s) carried one in the last 24h, last %s (%s: %s)", n,
			last.At.Local().Format("Jan 2 15:04"), last.Tool, strings.Join(last.Names, ", "))
	}
	fmt.Fprintln(out)
}

// environ is the process environment as a map.
func environ() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			out[k] = v
		}
	}
	return out
}

// guardFiles are the files guard fingerprinted a secret from: a command that sends one of
// them by name gets guard's answer (docs/M32-egress-by-reference.md §2). Paths and names only.
func guardFiles(secrets []guard.Secret, refused []guard.Entry, home string) []gateway.WatchedFile {
	skip := map[string]bool{}
	for _, r := range refused {
		skip[r.Name] = true
	}
	seen := map[string]bool{}
	var out []gateway.WatchedFile
	for _, s := range secrets {
		if s.Path == "" || skip[s.Name] || seen[s.Path] {
			continue
		}
		seen[s.Path] = true
		name := filepath.ToSlash(s.Path)
		if home != "" {
			if rel, err := filepath.Rel(home, s.Path); err == nil && !strings.HasPrefix(rel, "..") {
				name = "~/" + filepath.ToSlash(rel)
			}
		}
		out = append(out, gateway.WatchedFile{Path: s.Path, Kind: gateway.FileGuard, Name: name, Real: gateway.RealPath(s.Path)})
	}
	return out
}
