package main

// Solo mode (docs/M19-solo-mode.md): snare up, snare status, snare down.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/advise"
	"github.com/danielguillaumont/snare/internal/clientcfg"
	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/guard"
	"github.com/danielguillaumont/snare/internal/plant"
	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/solo"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

// soloOptions are the settings up, status and down share.
type soloOptions struct {
	Paths          solo.Paths
	Home           string
	ClaudeSettings string // empty: Claude Code not found, or -hooks=false
	CursorHooks    string // ~/.cursor/hooks.json; empty: Cursor not found (docs/M30-agents.md)
	CodexHooks     string // $CODEX_HOME/hooks.json; empty: Codex not found
	CopilotHooks   string // $COPILOT_HOME/hooks/snare.json; empty: Copilot not found
	Exe            string
	GOOS           string
	// up only
	Repos     []string
	BasePort  int
	PublicURL string
	// RelayURL is the relay's poll URL (-relay); its key comes from RelayKeyIn or
	// SNARE_RELAY_KEY (docs/M25-relay.md §4).
	RelayURL   string
	RelayKeyIn io.Reader
	NoService  bool
	NoHooks    bool // -hooks=false
	// Guard is the hook's answer to a tool call carrying one of this machine's secrets
	// (docs/M28-guard.md): ask, deny, warn, or off.
	Guard string
	// down only
	Purge bool
	// run runs service-manager commands (tests replace it)
	run func(string, ...string) error
}

// soloDir is the solo state directory: SNARE_SOLO_HOME, else ~/.snare/solo.
func soloDir() (string, error) {
	if d := os.Getenv("SNARE_SOLO_HOME"); d != "" {
		return filepath.Abs(d)
	}
	return solo.DefaultDir()
}

// soloClient returns an admin client for the solo server, if solo mode is set up here.
func soloClient() (*admin.Client, bool) {
	dir, err := soloDir()
	if err != nil {
		return nil, false
	}
	e, _, err := solo.ReadEnv(solo.At(dir))
	if err != nil || e["SNARE_ADMIN_KEY"] == "" {
		return nil, false
	}
	return &admin.Client{BaseURL: e.AdminURL(), Key: e["SNARE_ADMIN_KEY"]}, true
}

func soloFlags(name string, args []string, extra func(*flag.FlagSet, *soloOptions)) (soloOptions, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	home := fs.String("home", "", "solo state directory (default $SNARE_SOLO_HOME, else ~/.snare/solo)")
	hooks := fs.Bool("hooks", true, "install, check or remove Snare's agent hook in each agent found (~/.claude, ~/.cursor, ~/.codex)")
	agents := fs.String("agents", strings.Join(gateway.Agents, ","), "the agents to manage hooks in, when found: claude, cursor, codex, copilot (docs/M30-agents.md, docs/M31-copilot.md)")
	claude := fs.String("claude-settings", "", "Claude Code settings file (default ~/.claude/settings.json)")
	cursor := fs.String("cursor-hooks", "", "Cursor hooks file (default ~/.cursor/hooks.json)")
	codex := fs.String("codex-hooks", "", "Codex hooks file (default $CODEX_HOME/hooks.json, else ~/.codex/hooks.json)")
	copilot := fs.String("copilot-hooks", "", "Snare's Copilot hook file (default $COPILOT_HOME/hooks/snare.json, else ~/.copilot/hooks/snare.json)")
	var o soloOptions
	if extra != nil {
		extra(fs, &o)
	}
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		return o, fmt.Errorf("%s takes no arguments, got %q", name, fs.Args())
	}
	dir := *home
	var err error
	if dir == "" {
		if dir, err = soloDir(); err != nil {
			return o, err
		}
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return o, err
	}
	o.Paths = solo.At(dir)
	o.Home, _ = os.UserHomeDir()
	o.NoHooks = !*hooks
	if *hooks {
		want := strings.Split(*agents, ",")
		for _, a := range want {
			if a = strings.TrimSpace(a); a != "" && !gateway.ValidAgent(a) {
				return o, fmt.Errorf("-agents: unknown agent %q (want claude, cursor or codex)", a)
			}
		}
		o.ClaudeSettings, o.CursorHooks, o.CodexHooks, o.CopilotHooks = *claude, *cursor, *codex, *copilot
		o.findAgents(want)
	}
	if o.Exe, err = os.Executable(); err != nil {
		return o, err
	}
	o.GOOS, o.run = runtime.GOOS, solo.RunCommand
	return o, nil
}

func upCmd(args []string) error {
	var repos string
	o, err := soloFlags("up", args, func(fs *flag.FlagSet, o *soloOptions) {
		fs.StringVar(&repos, "repo", ".", "comma-separated git repositories to plant a honey .env in (\"\" for none); a directory that isn't a git repository is skipped")
		fs.IntVar(&o.BasePort, "ports", solo.DefaultBasePort, "first of three loopback ports: callback, admin API, dashboard (first run only)")
		fs.StringVar(&o.Guard, "guard", gateway.GuardAsk, "a tool call carrying one of this machine's secrets: ask, deny, warn or off (docs/M28-guard.md)")
		fs.StringVar(&o.RelayURL, "relay", "", "your relay's URL from snare relay deploy, ending in its poll path; the key is read from stdin (docs/M25-relay.md)")
		fs.StringVar(&o.PublicURL, "public-url", "", "public URL that reaches the callback listener, so a honey key used off this machine still calls back (first run only)")
		fs.BoolVar(&o.NoService, "no-service", false, "start the server as a detached process instead of a background service (doesn't survive a reboot)")
	})
	if err != nil {
		return err
	}
	for _, r := range strings.Split(repos, ",") {
		if r = strings.TrimSpace(r); r != "" {
			abs, err := filepath.Abs(r)
			if err != nil {
				return err
			}
			o.Repos = append(o.Repos, abs)
		}
	}
	if o.RelayURL != "" {
		if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice == 0 {
			o.RelayKeyIn = os.Stdin // piped: snare up -relay URL < relay.key
		}
	}
	return runUp(context.Background(), o, os.Stdout)
}

func runUp(ctx context.Context, o soloOptions, out io.Writer) error {
	p := o.Paths
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	e, from, err := solo.ReadEnv(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		e = solo.NewEnv(p, o.BasePort, o.PublicURL)
		fmt.Fprintf(out, "new solo setup in %s (fresh keys)\n", p.Dir)
	case err != nil:
		return err
	default:
		fmt.Fprintf(out, "using %s\n", from)
	}
	if err := moveLegacyEnv(ctx, o, e, out); err != nil {
		return err
	}
	if solo.HasSecretsInFile(p) { // written before 0.14: keys move into snare.db (M26)
		if err := solo.Save(p, e); err != nil {
			return err
		}
		fmt.Fprintf(out, "moved Snare's keys from %s into %s\n", filepath.Base(p.Env), filepath.Base(p.DB))
	}
	relayChanged, err := configureRelay(ctx, o, e, out)
	if err != nil {
		return err
	}
	if relayChanged && solo.Healthy(ctx, e.AdminURL()) { // restart with the relay settings
		if err := stopServer(ctx, o, e); err != nil {
			return err
		}
	}

	// 1. The server.
	if solo.Healthy(ctx, e.AdminURL()) {
		fmt.Fprintf(out, "server already running (%s)\n", e[solo.KeyMode])
	} else {
		mode := "service"
		if o.NoService {
			mode = "detached"
		}
		if err := solo.Save(p, e); err != nil { // the service reads it
			return err
		}
		if mode == "service" {
			svc, err := o.service()
			if err == nil {
				err = svc.Install()
			}
			if err != nil {
				fmt.Fprintf(out, "background service not installed (%v); starting a detached process instead, which won't survive a reboot\n", err)
				mode = "detached"
			}
		}
		if mode == "detached" {
			if err := solo.StartDetached(o.Exe, p); err != nil {
				return fmt.Errorf("starting the server: %w", err)
			}
		}
		e[solo.KeyMode] = mode
		if !solo.WaitHealthy(ctx, e.AdminURL(), 15*time.Second) {
			return fmt.Errorf("the server didn't come up at %s; see %s", e.AdminURL(), p.ServerLog)
		}
		fmt.Fprintf(out, "server running as a %s on %s\n", map[string]string{"service": "background service", "detached": "detached process"}[mode], e["SNARE_HTTP_ADDR"])
	}
	op := &admin.Client{BaseURL: e.AdminURL(), Key: e["SNARE_ADMIN_KEY"]}

	// 2. A dashboard key, once.
	if e[solo.KeyViewerKey] == "" {
		k, err := op.IssueKey(store.DefaultTenant, store.RoleViewer)
		if err != nil {
			return fmt.Errorf("dashboard key: %w", err)
		}
		e[solo.KeyViewerKey] = k.Key
	}
	if err := solo.Save(p, e); err != nil {
		return err
	}

	// 3. Honey .env files, kept out of git. With a new relay, the ones planted earlier call
	// the old address: plant them again (docs/M25-relay.md §4).
	if relayChanged {
		if err := replantRepos(op, p, out); err != nil {
			return err
		}
	}
	planted := plantedRepos(p.Manifest)
	for _, dir := range o.Repos {
		if planted[filepath.Clean(dir)] {
			fmt.Fprintf(out, "honey .env  %s: already planted\n", dir)
			continue
		}
		how, err := solo.EnsureIgnored(dir, plant.RepoFile)
		if err != nil {
			return err
		}
		if how == solo.NotARepo {
			fmt.Fprintf(out, "honey .env  %s: not a git repository, skipped (plant one with snare plant repo)\n", dir)
			continue
		}
		entries, err := plant.Repo(op, dir, plant.Options{Layout: plant.LayoutKey})
		if err != nil {
			return err
		}
		if err := plant.AppendManifest(p.Manifest, entries); err != nil {
			return err
		}
		fmt.Fprintf(out, "honey .env  %s (%s)\n", filepath.Join(dir, plant.RepoFile), how)
	}

	// 4. The Claude Code hook, and the liveness check through it.
	e[solo.KeyHooks] = "on"
	if o.NoHooks {
		e[solo.KeyHooks] = "off"
	}
	if err := solo.Save(p, e); err != nil {
		return err
	}
	targets := o.agentTargets()
	if len(targets) > 0 {
		if _, err := os.Stat(p.HookConfig); err != nil {
			entries, err := plant.Hook(op, plant.HookOptions{ConfigPath: p.HookConfig})
			if err != nil {
				return fmt.Errorf("plant hook: %w", err)
			}
			if err := plant.AppendManifest(p.Manifest, entries); err != nil {
				return err
			}
		} else if _, err := plant.RefreshHook(op, p.HookConfig); err != nil { // know the repo just planted
			return err
		}
		// The honey files by path, so a command that sends one by name is blocked too
		// (docs/M32-egress-by-reference.md).
		if _, err := plant.RefreshHoneyFiles(p.HookConfig, p.Manifest); err != nil {
			return err
		}
		for _, t := range targets {
			if err := installAgentHook(t, o.Exe, p.HookConfig, out); err != nil {
				return err
			}
		}
		hc, err := gateway.LoadHookConfig(p.HookConfig)
		if err != nil {
			return err
		}
		g := hc.Gateway()
		msg, err := verify(ctx, initOptions{Admin: op, BeatWait: 10 * time.Second}, gatewayCheck{p.HookConfig, &g})
		if err != nil {
			return fmt.Errorf("alert path not verified: %w", err)
		}
		fmt.Fprintf(out, "verified    %s\n", msg)
		switch o.Guard {
		case "off":
			if err := plant.UpdateHook(p.HookConfig, func(c *gateway.HookConfig) error { c.Guard = nil; return nil }); err != nil {
				return err
			}
			fmt.Fprintln(out, "guard       off (-guard=off)")
		case gateway.GuardAsk, gateway.GuardDeny, gateway.GuardWarn:
			if _, err := armGuard(p.HookConfig, guard.Sources{Home: o.Home, Dirs: o.Repos}, o.Guard, out); err != nil {
				return fmt.Errorf("guard: %w", err)
			}
		default:
			return fmt.Errorf("-guard %q: want ask, deny, warn or off", o.Guard)
		}
		for _, t := range targets {
			if err := selfCheck(ctx, t, o.Exe, p.HookConfig); err != nil {
				return fmt.Errorf("%s hook: %w", t.name(), err)
			}
			line := fmt.Sprintf("verified    %s: the installed hook runs and answers", t.name())
			if o.Guard != "off" && t.Agent != gateway.AgentClaude {
				line += "; guard " + guardLine(t.Agent, o.Guard)
			}
			fmt.Fprintln(out, line)
		}
	} else if o.NoHooks {
		fmt.Fprintln(out, "agent hooks off (-hooks=false)")
	} else {
		fmt.Fprintln(out, "No agent found (no ~/.claude, ~/.cursor or ~/.codex): no agent hook installed")
	}

	fmt.Fprintln(out)
	if err := coverage(p.Manifest, out); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nArmed. Alerts show as desktop notifications and are logged to %s.\n", p.NotifyLog)
	fmt.Fprintf(out, "Dashboard: %s (sign in with %s from %s)\n", e.DashboardURL(), solo.KeyViewerKey, p.Env)
	if e.LoopbackOnly() {
		fmt.Fprintln(out, offMachine)
	}
	fmt.Fprintln(out, "Check any time with: snare status. Stop with: snare down")
	return nil
}

const offMachine = "Note: tokens call back to 127.0.0.1. A honey key copied off this machine and used elsewhere is not seen; " +
	"Snare catches the agent here, not a thief elsewhere (snare relay deploy, then snare up -relay, changes that)."

func (o soloOptions) service() (solo.Service, error) {
	s := solo.Service{GOOS: o.GOOS, Exe: o.Exe, Paths: o.Paths, Home: o.Home, UID: os.Getuid(), Run: o.run}
	if o.GOOS == "windows" {
		u, err := user.Current()
		if err != nil {
			return s, err
		}
		s.User = u.Username
	}
	return s, nil
}

// plantedRepos returns the directories with a repo honey file in the manifest.
func plantedRepos(manifest string) map[string]bool {
	out := map[string]bool{}
	ps, err := advise.LoadManifest(manifest)
	if err != nil {
		return out
	}
	for _, p := range ps {
		if p.Type == "repo" {
			out[filepath.Clean(filepath.Dir(p.Path))] = true
		}
	}
	return out
}

func statusCmd(args []string) error {
	o, err := soloFlags("status", args, nil)
	if err != nil {
		return err
	}
	os.Exit(runStatus(context.Background(), o, os.Stdout))
	return nil
}

// configureRelay applies -relay: it checks the relay answers a poll with this key, learns its
// URL path, and points minted honey URLs at it. It reports whether anything changed.
func configureRelay(ctx context.Context, o soloOptions, e solo.Env, out io.Writer) (bool, error) {
	if o.RelayURL == "" {
		return false, nil
	}
	if o.PublicURL != "" {
		return false, errors.New("use -relay or -public-url, not both")
	}
	origin, err := relay.Origin(o.RelayURL)
	if err != nil {
		return false, err
	}
	if err := relay.CheckHost(origin); err != nil {
		return false, err
	}
	key := readRelayKey(o.RelayKeyIn)
	if key == "" && e["SNARE_RELAY_URL"] == o.RelayURL {
		key = e["SNARE_RELAY_KEY"]
	}
	if len(key) < relay.MinKeyLen {
		return false, errors.New("-relay needs the relay key on stdin or in SNARE_RELAY_KEY: snare up -relay URL < relay.key")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	b, err := relay.Client{URL: o.RelayURL, Key: key}.Fetch(cctx, 0)
	if err != nil {
		return false, fmt.Errorf("relay check: %w", err)
	}
	want := map[string]string{"SNARE_RELAY_URL": o.RelayURL, "SNARE_RELAY_KEY": key, "SNARE_PUBLIC_URL": origin, "SNARE_URL_PATH": b.URLPath}
	changed := false
	for k, v := range want {
		if e[k] != v {
			e[k], changed = v, true
		}
	}
	fmt.Fprintf(out, "relay       %s answers; honey URLs call it (URL path %s)\n", origin, b.URLPath)
	return changed, nil
}

// stopServer stops the running solo server, so step 1 of runUp starts it with new settings.
func stopServer(ctx context.Context, o soloOptions, e solo.Env) error {
	if e[solo.KeyMode] == "service" {
		svc, err := o.service()
		if err != nil {
			return err
		}
		svc.Uninstall()
	} else {
		solo.StopPID(o.Paths.PID)
	}
	if !solo.WaitDown(ctx, e.AdminURL(), 15*time.Second) {
		return errors.New("the running server didn't stop; run snare down, then snare up again")
	}
	return nil
}

// replantRepos plants again the honey files snare up manages, where the file still holds a
// honey value: the check down -purge uses. A file the user changed is kept and reported. Old
// tokens stay valid.
func replantRepos(op *admin.Client, p solo.Paths, out io.Writer) error {
	ps, err := advise.LoadManifest(p.Manifest)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	m, err := honeyMatcher(op)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, pl := range ps {
		if pl.Type != "repo" || done[pl.Path] {
			continue
		}
		done[pl.Path] = true
		b, err := os.ReadFile(pl.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, ours := m.Find(string(b)); !ours {
			fmt.Fprintf(out, "kept %s: it no longer holds a honey value (plant it again with snare plant repo)\n", pl.Path)
			continue
		}
		if err := os.Remove(pl.Path); err != nil {
			return err
		}
		entries, err := plant.Repo(op, filepath.Dir(pl.Path), plant.Options{Layout: plant.LayoutKey})
		if err != nil {
			return err
		}
		if err := plant.AppendManifest(p.Manifest, entries); err != nil {
			return err
		}
		fmt.Fprintf(out, "honey .env  %s planted again: it calls the relay now\n", pl.Path)
	}
	return nil
}

// honeyMatcher finds any of the server's honey values in text.
func honeyMatcher(op *admin.Client) (*token.Matcher, error) {
	salt := randHex(16)
	fr, err := op.Fingerprints(salt)
	if err != nil {
		return nil, err
	}
	set := token.FingerprintSet{}
	for _, fp := range fr.Fingerprints {
		set.Add(fp)
	}
	return token.NewMatcher(salt, set), nil
}

// moveLegacyEnv moves solo.env, the key file's name before 0.12, to server.conf. A running
// background service names the old file, so it is stopped here and installed again by step 1
// of runUp (docs/M19-solo-mode.md, Snare's own keys).
func moveLegacyEnv(ctx context.Context, o soloOptions, e solo.Env, out io.Writer) error {
	p := o.Paths
	if _, err := os.Stat(p.LegacyEnv); err != nil {
		return nil
	}
	if e[solo.KeyMode] == "service" && solo.Healthy(ctx, e.AdminURL()) {
		svc, err := o.service()
		if err != nil {
			return err
		}
		svc.Uninstall()
		if !solo.WaitDown(ctx, e.AdminURL(), 15*time.Second) {
			return fmt.Errorf("moving %s: the background service didn't stop", p.LegacyEnv)
		}
	}
	if _, err := solo.MoveLegacyEnv(p); err != nil {
		return fmt.Errorf("moving %s: %w", p.LegacyEnv, err)
	}
	fmt.Fprintf(out, "moved solo.env to server.conf: secret hunts look for *.env files (M24)\n")
	return nil
}

// runStatus prints what is armed and returns the exit code: 0 when the server is up and every
// expected path is verified, 1 otherwise.
func runStatus(ctx context.Context, o soloOptions, out io.Writer) int {
	p := o.Paths
	e, _, err := solo.ReadEnv(p)
	if err != nil {
		fmt.Fprintf(out, "Solo mode is not set up here (%s): run snare up\n", p.Env)
		return 1
	}
	ok := true
	mode := e[solo.KeyMode]
	if mode == "" {
		mode = "unknown"
	}
	if !solo.Healthy(ctx, e.AdminURL()) {
		fmt.Fprintf(out, "Server:  DOWN (%s; expected at %s). Start it with snare up; log: %s\n", mode, e.AdminURL(), p.ServerLog)
		return 1
	}
	fmt.Fprintf(out, "Server:  up, %s; callback %s, dashboard %s\n", map[string]string{"service": "background service", "detached": "detached process (won't survive a reboot)"}[mode], e["SNARE_HTTP_ADDR"], e.DashboardURL())
	op := &admin.Client{BaseURL: e.AdminURL(), Key: e["SNARE_ADMIN_KEY"]}
	if e["SNARE_RELAY_URL"] != "" { // docs/M25-relay.md §4
		rs, err := op.Relay()
		switch {
		case err != nil:
			fmt.Fprintf(out, "Relay:   unknown (%v)\n", err)
			ok = false
		case !rs.Configured:
			fmt.Fprintln(out, "Relay:   set in server.conf but the server isn't polling it: run snare up")
			ok = false
		case !rs.Healthy:
			why := rs.LastError
			if why == "" {
				why = "no successful poll yet"
			}
			fmt.Fprintf(out, "Relay:   DOWN at %s (%s). A honey key used off this machine isn't seen until polls succeed.\n", rs.Host, why)
			ok = false
		default:
			fmt.Fprintf(out, "Relay:   %s, polled %s ago", rs.Host, time.Since(*rs.LastOK).Round(time.Second))
			if rs.Dropped > 0 {
				fmt.Fprintf(out, "; %d requests dropped at the relay's caps (a flood can hide a hit)", rs.Dropped)
			}
			if rs.Skipped > 0 {
				fmt.Fprintf(out, "; %d relayed request(s) could not be recorded here and were skipped (see the server log)", rs.Skipped)
			}
			fmt.Fprintln(out)
		}
	}

	fmt.Fprintln(out, "Paths (last verified):")
	beats, err := op.Heartbeats()
	if err != nil {
		fmt.Fprintf(out, "  can't read heartbeats: %v\n", err)
		ok = false
	}
	// Gateways beat every 15 minutes, so a stale gateway channel is a broken path. A hook only
	// beats when snare up verifies it; it reports to the same loopback listener the server
	// probes on the http channel, so for a hook-only setup the gateway line is information.
	gateways := false
	if ps, err := advise.LoadManifest(p.Manifest); err == nil {
		for _, pl := range ps {
			gateways = gateways || pl.Type == "gateway"
		}
	}
	for _, b := range beats {
		age := "never"
		if b.AgeSeconds >= 0 {
			age = (time.Duration(b.AgeSeconds) * time.Second).String() + " ago"
		}
		note := ""
		counts := b.State != store.BeatOK && (b.Channel != store.BeatGateway || gateways)
		if b.Channel == store.BeatGateway && !gateways {
			note = " (agent hook, checked by snare up; the http line covers its listener)"
		}
		fmt.Fprintf(out, "  %-8s %-6s %s%s\n", b.Channel, b.State, age, note)
		if counts {
			ok = false
		}
	}
	if len(beats) == 0 {
		fmt.Fprintln(out, "  none yet")
		ok = false
	}

	fmt.Fprintln(out, "Agents:")
	switch {
	case e[solo.KeyHooks] == "off":
		fmt.Fprintln(out, "  hooks off (snare up -hooks=false)")
	case len(o.agentTargets()) == 0:
		fmt.Fprintln(out, "  none found (no ~/.claude, ~/.cursor or ~/.codex)")
	default:
		if !agentStatus(o, p.HookConfig, time.Now(), out) {
			ok = false
		}
		hookSkips(p.HookConfig, time.Now(), out)
		guardStatus(p.HookConfig, time.Now(), out)
	}
	fmt.Fprintln(out, "  Other agents' MCP servers can go behind the gateway with snare init")

	fmt.Fprintln(out)
	_ = coverage(p.Manifest, out)
	fmt.Fprintln(out, "Not armed by snare up: context canaries (snare plant prompt / plant memory), MCP gateway decoys (snare init)")

	if ins, err := op.Incidents(50); err == nil {
		open := 0
		for _, in := range ins {
			if in.Open > 0 {
				open++
			}
		}
		if open > 0 {
			fmt.Fprintf(out, "\nOpen incidents: %d, newest #%d (snare incidents -id %d)\n", open, ins[0].ID, ins[0].ID)
		} else {
			fmt.Fprintln(out, "\nOpen incidents: none")
		}
	}
	if e.LoopbackOnly() {
		fmt.Fprintln(out, "\n"+offMachine)
	}
	if ok {
		fmt.Fprintln(out, "\nArmed and verified.")
		return 0
	}
	fmt.Fprintln(out, "\nNot fully armed: see above.")
	return 1
}

// hookSkips prints the checks the hook skipped in the last day (docs/M27-hardening.md §4): a
// hook fails open on purpose, but not silently.
func hookSkips(config string, now time.Time, out io.Writer) {
	state := config + ".state"
	if c, err := gateway.LoadHookConfig(config); err == nil {
		state = c.StateFile
	}
	n, last, err := gateway.ReadSkips(state, now.Add(-24*time.Hour))
	switch {
	case err != nil:
		fmt.Fprintf(out, "  Hook: skipped-checks log unreadable: %v\n", err)
	case n > 0:
		fmt.Fprintf(out, "  Hook: %d check(s) skipped in the last 24h; last %s: %s\n",
			n, last.At.Local().Format("Jan 2 15:04"), last.Reason)
	}
}

// hookInstalled reports whether Claude Code's settings run snare hook with this config.
func hookInstalled(settings, config string) bool {
	b, err := os.ReadFile(settings)
	if err != nil {
		return false
	}
	var s struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if json.Unmarshal(b, &s) != nil {
		return false
	}
	found := map[string]bool{}
	for ev, groups := range s.Hooks {
		for _, g := range groups {
			for _, h := range g.Hooks {
				if clientcfg.IsSnareHook(h.Command) && strings.Contains(h.Command, filepath.ToSlash(config)) {
					found[ev] = true
				}
			}
		}
	}
	_, err = os.Stat(config)
	return found["PreToolUse"] && found["PostToolUse"] && err == nil
}

func downCmd(args []string) error {
	o, err := soloFlags("down", args, func(fs *flag.FlagSet, o *soloOptions) {
		fs.BoolVar(&o.Purge, "purge", false, "also delete the state directory and the honey files snare up planted")
	})
	if err != nil {
		return err
	}
	return runDown(context.Background(), o, os.Stdout)
}

func runDown(ctx context.Context, o soloOptions, out io.Writer) error {
	p := o.Paths
	e, _, err := solo.ReadEnv(p)
	if err != nil {
		return fmt.Errorf("solo mode is not set up here (%s)", p.Env)
	}
	for _, t := range o.agentTargets() {
		if _, err := uninstallAgentHook(t, out); err != nil {
			return err
		}
	}
	up := solo.Healthy(ctx, e.AdminURL())
	if o.Purge && up {
		if err := purgeHoney(e, p.Manifest, out); err != nil {
			return err
		}
	} else if o.Purge {
		fmt.Fprintln(out, "server is down: honey files can't be checked, so they are kept (see the manifest)")
	}
	if e[solo.KeyMode] == "service" {
		if svc, err := o.service(); err == nil {
			svc.Uninstall()
		}
	}
	if solo.Healthy(ctx, e.AdminURL()) {
		solo.StopPID(p.PID)
	}
	for i := 0; i < 50 && solo.Healthy(ctx, e.AdminURL()); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if solo.Healthy(ctx, e.AdminURL()) {
		return fmt.Errorf("the server at %s is still running", e.AdminURL())
	}
	fmt.Fprintln(out, "server stopped")
	if o.Purge {
		// The service has stopped; give Windows a moment to release the database file.
		var err error
		for i := 0; i < 20; i++ {
			if err = os.RemoveAll(p.Dir); err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "removed %s\n", p.Dir)
	} else {
		fmt.Fprintf(out, "kept %s and the planted honey files; snare up resumes, snare down -purge removes them\n", p.Dir)
	}
	return nil
}

// purgeHoney deletes the repo honey files in the manifest that still hold a honey value. A
// file that holds none was rewritten by someone, and is kept.
func purgeHoney(e solo.Env, manifest string, out io.Writer) error {
	ps, err := advise.LoadManifest(manifest)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	op := &admin.Client{BaseURL: e.AdminURL(), Key: e["SNARE_ADMIN_KEY"]}
	m, err := honeyMatcher(op)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, pl := range ps {
		if pl.Type != "repo" || done[pl.Path] {
			continue
		}
		done[pl.Path] = true
		b, err := os.ReadFile(pl.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, ours := m.Find(string(b)); !ours {
			fmt.Fprintf(out, "kept %s: it no longer holds a honey value\n", pl.Path)
			continue
		}
		if err := os.Remove(pl.Path); err != nil {
			return err
		}
		fmt.Fprintf(out, "removed %s\n", pl.Path)
	}
	return nil
}
