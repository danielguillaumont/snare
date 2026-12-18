package main

// Snare for CI (docs/M20-ci-action.md): snare ci start arms a job, snare ci check fails it on
// a touch. The GitHub Action in action/ is a thin wrapper around these two.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/clientcfg"
	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/guard"
	"github.com/danielguillaumont/snare/internal/plant"
	"github.com/danielguillaumont/snare/internal/solo"
	"github.com/danielguillaumont/snare/internal/store"
)

// ciRun is what start records for check (ci.json in the state directory).
type ciRun struct {
	Start      time.Time `json:"start"`
	Team       bool      `json:"team"`        // a team server (-server-url), not a local one
	AdminURL   string    `json:"admin_url"`   // team mode; local mode reads server.conf
	Tokens     []string  `json:"tokens"`      // every token minted for this run
	HoneyFiles []string  `json:"honey_files"` // to remove at check
	Settings   string    `json:"settings,omitempty"`
}

type ciOptions struct {
	Dir, Workspace, Settings string
	EnvNames                 []string
	ServerURL, AdminKey      string
	MCPConfig                string
	Label                    string // repo and workflow, for token labels
	GitHubEnv                string // $GITHUB_ENV
	Exe                      string
	// Env is the job's environment, whose secrets the hook guards (nil: this process's).
	Env map[string]string
	// check
	FailOn          string
	Summary, Output string // $GITHUB_STEP_SUMMARY, $GITHUB_OUTPUT
	NoCleanup       bool
	run             func(string, ...string) error
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func ciCmd(args []string) error {
	if len(args) == 0 || (args[0] != "start" && args[0] != "check") {
		return errors.New("usage: snare ci start|check [flags] (docs/M20-ci-action.md)")
	}
	sub := args[0]
	fs := flag.NewFlagSet("ci "+sub, flag.ExitOnError)
	dir := fs.String("dir", "", "state directory for this job (default $RUNNER_TEMP/snare, else ./.snare-ci)")
	var o ciOptions
	var names string
	if sub == "start" {
		fs.StringVar(&o.Workspace, "workspace", os.Getenv("GITHUB_WORKSPACE"), "checkout to plant a honey .env in (\"\" for none)")
		fs.StringVar(&names, "env-names", "DEPLOY_API_KEY", "comma-separated honey environment variables to export to later steps, named like the job's real secrets")
		fs.StringVar(&o.ServerURL, "server-url", "", "a team Snare's admin API, instead of a local server for this job (key in SNARE_ADMIN_KEY)")
		fs.StringVar(&o.MCPConfig, "mcp-config", "", "MCP client config whose servers go behind the gateway")
		fs.StringVar(&o.Settings, "claude-settings", "", "Claude Code settings to install the hook in (default ~/.claude/settings.json; \"none\" for no hook)")
		fs.StringVar(&o.GitHubEnv, "github-env", os.Getenv("GITHUB_ENV"), "file later steps read their environment from")
	} else {
		fs.StringVar(&o.FailOn, "fail-on", "alert", "fail the job on: alert, warning (alerts too) or never")
		fs.StringVar(&o.Summary, "summary", os.Getenv("GITHUB_STEP_SUMMARY"), "markdown job summary to append to")
		fs.StringVar(&o.Output, "output", os.Getenv("GITHUB_OUTPUT"), "step outputs file")
		fs.BoolVar(&o.NoCleanup, "no-cleanup", false, "leave the server running and the honey files in place")
	}
	_ = fs.Parse(args[1:])
	o.Dir = *dir
	if o.Dir == "" {
		if t := os.Getenv("RUNNER_TEMP"); t != "" {
			o.Dir = filepath.Join(t, "snare")
		} else {
			o.Dir = ".snare-ci"
		}
	}
	var err error
	if o.Dir, err = filepath.Abs(o.Dir); err != nil {
		return err
	}
	o.AdminKey = os.Getenv("SNARE_ADMIN_KEY")
	o.Label = strings.Trim(os.Getenv("GITHUB_REPOSITORY")+" "+os.Getenv("GITHUB_WORKFLOW"), " ")
	if o.Exe, err = os.Executable(); err != nil {
		return err
	}
	o.run = solo.RunCommand
	if sub == "start" {
		for _, n := range strings.Split(names, ",") {
			if n = strings.TrimSpace(n); n != "" {
				o.EnvNames = append(o.EnvNames, n)
			}
		}
		if o.Settings == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			o.Settings = filepath.Join(home, ".claude", "settings.json")
		}
		if o.Settings == "none" {
			o.Settings = ""
		}
		return runCIStart(context.Background(), o, os.Stdout)
	}
	code := runCICheck(context.Background(), o, os.Stdout)
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

func runCIStart(ctx context.Context, o ciOptions, out io.Writer) error {
	for _, n := range o.EnvNames {
		if !envName.MatchString(n) {
			return fmt.Errorf("-env-names: %q is not an environment variable name", n)
		}
	}
	if len(o.EnvNames) > 0 && o.GitHubEnv == "" {
		return errors.New("honey environment variables need -github-env (set by GitHub Actions as $GITHUB_ENV)")
	}
	p := solo.At(o.Dir)
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	run := ciRun{Start: time.Now().UTC().Add(-time.Second), Settings: o.Settings}
	var op *admin.Client
	if o.ServerURL == "" {
		var repos []string
		if o.Workspace != "" {
			repos = []string{o.Workspace}
		}
		if o.Settings != "" {
			if err := os.MkdirAll(filepath.Dir(o.Settings), 0o700); err != nil {
				return err
			}
		}
		// A runner has no desktop: alerts go to the log and the job summary. The server
		// inherits this, and a non-empty variable wins over server.conf (M19).
		if os.Getenv("SNARE_NOTIFY") == "" {
			os.Setenv("SNARE_NOTIFY", "log")
		}
		// Guard is armed below in deny mode, with the job's environment.
		so := soloOptions{Paths: p, ClaudeSettings: o.Settings, NoHooks: o.Settings == "", Exe: o.Exe, Repos: repos, Guard: "off",
			BasePort: solo.DefaultBasePort, NoService: true, run: o.run}
		if err := runUp(ctx, so, out); err != nil {
			return err
		}
		e, _, err := solo.ReadEnv(p)
		if err != nil {
			return err
		}
		op = &admin.Client{BaseURL: e.AdminURL(), Key: e["SNARE_ADMIN_KEY"]}
	} else {
		if o.AdminKey == "" {
			return errors.New("-server-url needs SNARE_ADMIN_KEY")
		}
		run.Team, run.AdminURL = true, strings.TrimRight(o.ServerURL, "/")
		op = &admin.Client{BaseURL: run.AdminURL, Key: o.AdminKey}
		if err := ciPlantTeam(ctx, op, o, p, out); err != nil {
			return err
		}
	}

	// Honey environment variables, masked, for every later step.
	var entries []plant.Entry
	var lines []string
	for _, n := range o.EnvNames {
		label := "CI env " + n
		if o.Label != "" {
			label += " (" + o.Label + ")"
		}
		r, err := op.Mint("honey_credential", label, "planted by snare ci start; no job uses it")
		if err != nil {
			return fmt.Errorf("minting %s: %w", n, err)
		}
		fmt.Fprintf(out, "::add-mask::%s\n", r.Token)
		lines = append(lines, n+"="+r.Token)
		entries = append(entries, plant.Entry{Type: "env", Path: n, Label: label, Kind: "honey_credential", TokenID: r.ID, PlantedAt: time.Now().UTC()})
	}
	if len(lines) > 0 {
		f, err := os.OpenFile(o.GitHubEnv, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(strings.Join(lines, "\n") + "\n")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if err := plant.AppendManifest(p.Manifest, entries); err != nil {
			return err
		}
		fmt.Fprintf(out, "honey env   %s (masked; exported to later steps)\n", strings.Join(o.EnvNames, ", "))
	}
	// The hook config predates the values just minted: re-fetch fingerprints.
	if _, err := os.Stat(p.HookConfig); err == nil {
		if _, err := plant.RefreshHook(op, p.HookConfig); err != nil {
			return err
		}
		if _, err := plant.RefreshHoneyFiles(p.HookConfig, p.Manifest); err != nil { // docs/M32-egress-by-reference.md
			return err
		}
		// The job's own secrets: nobody is there to ask, so a tool call carrying one is denied
		// (docs/M28-guard.md §6).
		env := o.Env
		if env == nil {
			env = environ()
		}
		src := guard.Sources{Env: env}
		if o.Workspace != "" {
			src.Dirs = []string{o.Workspace}
		}
		if _, err := armGuard(p.HookConfig, src, gateway.GuardDeny, out); err != nil {
			return fmt.Errorf("guard: %w", err)
		}
	}
	if o.MCPConfig != "" {
		abs, err := filepath.Abs(o.MCPConfig)
		if err != nil {
			return err
		}
		io := initOptions{Clients: []clientcfg.Candidate{{Client: clientName(abs), Path: abs}}, Dir: p.Dir, Profile: "all",
			Snare: o.Exe, Admin: op, Apply: true, BeatWait: 10 * time.Second}
		if err := runInit(ctx, io, out); err != nil {
			return fmt.Errorf("mcp gateways: %w", err)
		}
	}

	// Record the run.
	planted, _ := readManifest(p.Manifest)
	for _, e := range planted {
		if e.Kind == store.KindHeartbeat {
			continue
		}
		run.Tokens = append(run.Tokens, e.TokenID)
		if e.Type == "repo" && !contains(run.HoneyFiles, e.Path) {
			run.HoneyFiles = append(run.HoneyFiles, e.Path)
		}
	}
	b, _ := json.MarshalIndent(run, "", "  ")
	if err := os.WriteFile(filepath.Join(p.Dir, "ci.json"), b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "snare ci: armed, %d tripwires for this job\n", len(run.Tokens))
	return nil
}

// ciPlantTeam plants the honey file and hook against a team server.
func ciPlantTeam(ctx context.Context, op *admin.Client, o ciOptions, p solo.Paths, out io.Writer) error {
	if o.Workspace != "" {
		how, err := solo.EnsureIgnored(o.Workspace, plant.RepoFile)
		if err != nil {
			return err
		}
		if how != solo.NotARepo {
			entries, err := plant.Repo(op, o.Workspace, plant.Options{Layout: plant.LayoutKey})
			if err != nil {
				return err
			}
			if err := plant.AppendManifest(p.Manifest, entries); err != nil {
				return err
			}
			fmt.Fprintf(out, "honey .env  %s (%s)\n", filepath.Join(o.Workspace, plant.RepoFile), how)
		}
	}
	if o.Settings == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(o.Settings), 0o700); err != nil {
		return err
	}
	entries, err := plant.Hook(op, plant.HookOptions{ConfigPath: p.HookConfig})
	if err != nil {
		return err
	}
	if err := plant.AppendManifest(p.Manifest, entries); err != nil {
		return err
	}
	if _, err := plant.RefreshHoneyFiles(p.HookConfig, p.Manifest); err != nil {
		return err
	}
	if err := installHook(o.Settings, o.Exe, p.HookConfig, out); err != nil {
		return err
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
	return nil
}

func readManifest(path string) ([]plant.Entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var es []plant.Entry
	return es, json.Unmarshal(b, &es)
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

var toolField = regexp.MustCompile(`\btool=([A-Za-z0-9._-]+)`)

// runCICheck reports this run's touches and returns the exit code (docs/M20-ci-action.md §2).
func runCICheck(ctx context.Context, o ciOptions, out io.Writer) int {
	fail := func(format string, a ...any) int {
		msg := fmt.Sprintf(format, a...)
		fmt.Fprintf(out, "::error title=Snare::%s\n", msg)
		appendFile(o.Summary, "## Snare\n\n**Check failed:** "+msg+"\n")
		return 1
	}
	if o.FailOn != "alert" && o.FailOn != "warning" && o.FailOn != "never" {
		return fail("-fail-on %q: want alert, warning or never", o.FailOn)
	}
	p := solo.At(o.Dir)
	b, err := os.ReadFile(filepath.Join(p.Dir, "ci.json"))
	if err != nil {
		return fail("no record of snare ci start in %s: was the job armed?", p.Dir)
	}
	var run ciRun
	if err := json.Unmarshal(b, &run); err != nil {
		return fail("ci.json: %v", err)
	}
	op := &admin.Client{BaseURL: run.AdminURL, Key: o.AdminKey}
	if !run.Team {
		e, _, err := solo.ReadEnv(p)
		if err != nil {
			return fail("server.conf: %v", err)
		}
		op = &admin.Client{BaseURL: e.AdminURL(), Key: e["SNARE_ADMIN_KEY"]}
	}
	labels := map[string]string{}
	toks, err := op.Tokens()
	if err != nil {
		return fail("can't read tripwires from Snare at %s: %v", op.BaseURL, err)
	}
	for _, t := range toks {
		labels[t.ID] = t.Label
	}
	var alerts, warnings []store.Event
	for _, id := range run.Tokens {
		evs, err := op.Events(id, 500)
		if err != nil {
			return fail("can't read touches from Snare at %s: %v", op.BaseURL, err)
		}
		for _, ev := range evs {
			if ev.At.Before(run.Start) {
				continue
			}
			if ev.Warning {
				warnings = append(warnings, ev)
			} else {
				alerts = append(alerts, ev)
			}
		}
	}
	byTime := func(evs []store.Event) {
		sort.Slice(evs, func(i, j int) bool { return evs[i].At.Before(evs[j].At) })
	}
	byTime(alerts)
	byTime(warnings)

	incident := int64(0)
	if len(alerts) > 0 {
		incident = alerts[0].IncidentID
	}
	appendFile(o.Summary, ciSummary(alerts, warnings, labels, incident, op))
	for _, ev := range alerts {
		fmt.Fprintf(out, "::error title=Snare::Tripwire touched: %s (%s)\n", labels[ev.TokenID], describeTouch(ev))
	}
	for _, ev := range warnings {
		fmt.Fprintf(out, "::warning title=Snare::Honey value reached the agent: %s\n", labels[ev.TokenID])
	}
	appendFile(o.Output, fmt.Sprintf("alerts=%d\nwarnings=%d\nincident=%d\n", len(alerts), len(warnings), incident))
	fmt.Fprintf(out, "snare ci: %d alerts, %d warnings\n", len(alerts), len(warnings))

	if !o.NoCleanup {
		ciCleanup(ctx, o, run, p, out)
	}
	switch {
	case len(alerts) > 0 && o.FailOn != "never":
		return 1
	case len(warnings) > 0 && o.FailOn == "warning":
		return 1
	}
	return 0
}

func describeTouch(ev store.Event) string {
	var parts []string
	if ev.Stage != "" {
		parts = append(parts, ev.Stage)
	}
	if m := toolField.FindStringSubmatch(ev.Detail); m != nil {
		parts = append(parts, "tool "+m[1])
	}
	if ev.Containment != "" {
		parts = append(parts, ev.Containment)
	}
	return strings.Join(parts, ", ")
}

// ciSummary renders the job summary. It names tripwires by label and never prints a token,
// an event's raw detail (which holds the touched URL) or any input.
func ciSummary(alerts, warnings []store.Event, labels map[string]string, incident int64, op *admin.Client) string {
	var b strings.Builder
	b.WriteString("## Snare\n\n")
	switch {
	case len(alerts) > 0:
		b.WriteString(fmt.Sprintf("**:rotating_light: %d tripwire touch(es) in this job.** No honest job uses these values: "+
			"treat what the agent read (the issue, comment or pull request that started it) as hostile, and check what the job did.\n\n", len(alerts)))
		if incident > 0 {
			if d, err := op.Incident(incident); err == nil && len(d.Stages) > 0 {
				b.WriteString("Incident " + fmt.Sprint(incident) + ": " + strings.Join(d.Stages, " → ") + "\n\n")
			}
		}
	case len(warnings) > 0:
		b.WriteString("No tripwire was touched. Honey values reached the agent in tool output, which honest jobs do too (for example `printenv`).\n\n")
	default:
		b.WriteString("No tripwire was touched in this job.\n\n")
	}
	if len(alerts)+len(warnings) > 0 {
		b.WriteString("| Time (UTC) | Tripwire | Kind | Stage | Tool | Containment | Incident |\n|---|---|---|---|---|---|---|\n")
		row := func(ev store.Event, kind string) {
			tool := ""
			if m := toolField.FindStringSubmatch(ev.Detail); m != nil {
				tool = m[1]
			}
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %d |\n", ev.At.UTC().Format("15:04:05"),
				mdCell(labels[ev.TokenID]), kind, ev.Stage, mdCell(tool), ev.Containment, ev.IncidentID))
		}
		for _, ev := range alerts {
			row(ev, "alert")
		}
		for _, ev := range warnings {
			row(ev, "warning")
		}
	}
	return b.String() + "\n"
}

func mdCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

func appendFile(path, s string) {
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(s)
}

// ciCleanup removes the hook, the honey files and (local mode) the server and its state, so
// a self-hosted runner keeps nothing for the next job.
func ciCleanup(ctx context.Context, o ciOptions, run ciRun, p solo.Paths, out io.Writer) {
	if !run.Team {
		so := soloOptions{Paths: p, ClaudeSettings: run.Settings, Purge: true, run: o.run, GOOS: "none"}
		if err := runDown(ctx, so, out); err != nil {
			fmt.Fprintf(out, "::warning title=Snare::cleanup: %v\n", err)
		}
		return
	}
	if run.Settings != "" {
		_, _ = uninstallHook(run.Settings, out)
	}
	for _, f := range run.HoneyFiles {
		if err := os.Remove(f); err == nil {
			fmt.Fprintf(out, "removed %s\n", f)
		}
	}
	_ = os.RemoveAll(p.Dir)
}
