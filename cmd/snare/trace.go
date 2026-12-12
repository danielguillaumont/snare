package main

// snare trace (docs/M21-trace.md): from an incident to the poisoned input, the other
// sessions that read it, what to rotate, and a report.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/solo"
	"github.com/danielguillaumont/snare/internal/token"
	"github.com/danielguillaumont/snare/internal/trace"
)

type traceOptions struct {
	ID         int64
	Latest     bool
	Search     []string
	Reads      []string // read logs; empty: discovered
	Manifests  []string
	GitHub     bool
	Report     string
	Quarantine bool
	Yes        bool
	In         io.Reader
	run        func(string, ...string) error
	ghBody     func(kind, num string) (string, error)
}

func traceCmd(args []string) error {
	fs := flag.NewFlagSet("trace", flag.ExitOnError)
	id := fs.Int64("id", 0, "incident to trace")
	latest := fs.Bool("latest", false, "trace the most recent incident")
	search := fs.String("search", ".", "comma-separated directories where the agent's inputs may be (hashed to find the poisoned one)")
	reads := fs.String("reads", "", "comma-separated read logs, e.g. copied from other machines (default: this machine's, found beside planted configs)")
	manifest := fs.String("manifest", "snare-planted.json", "plant manifest, for the secrets to rotate first")
	_, ghErr := exec.LookPath("gh")
	gh := fs.Bool("github", ghErr == nil, "fetch GitHub issues and pull requests the agent read, with gh")
	report := fs.String("report", "", "write the report to this Markdown file")
	quarantine := fs.Bool("quarantine", false, "move the poisoned file aside, or label the poisoned issue snare-quarantine, after confirmation")
	yes := fs.Bool("yes", false, "with -quarantine: don't ask")
	_ = fs.Parse(args)
	if (*id == 0) == !*latest {
		return errors.New("usage: snare trace -id N | -latest [-search DIRS] [-reads LOGS] [-report FILE] [-quarantine]")
	}
	o := traceOptions{ID: *id, Latest: *latest, Search: splitList(*search), Reads: splitList(*reads), Manifests: []string{*manifest},
		GitHub: *gh, Report: *report, Quarantine: *quarantine, Yes: *yes, In: os.Stdin, run: solo.RunCommand, ghBody: ghBody}
	if dir, err := soloDir(); err == nil {
		o.Manifests = append(o.Manifests, solo.At(dir).Manifest)
		if len(o.Reads) == 0 {
			o.Reads = discoverReadLogs(append([]string{dir}, o.Search...))
		}
	}
	return runTrace(client(), o, os.Stdout)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// discoverReadLogs finds read logs directly in dirs (planted configs keep theirs beside
// them), including those of hooks whose reads are all still held in their state file.
func discoverReadLogs(dirs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range dirs {
		logs, _ := filepath.Glob(filepath.Join(d, "*.reads.jsonl"))
		states, _ := filepath.Glob(filepath.Join(d, "*.json.state"))
		for _, st := range states {
			logs = append(logs, strings.TrimSuffix(st, ".json.state")+".reads.jsonl")
		}
		for _, m := range logs {
			if a, err := filepath.Abs(m); err == nil && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func ghBody(kind, num string) (string, error) {
	out, err := exec.Command("gh", kind, "view", num, "--json", "body", "-q", ".body").Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("gh %s view %s: %s", kind, num, strings.TrimSpace(string(ee.Stderr)))
		}
		return "", err
	}
	return string(out), nil
}

func runTrace(c *admin.Client, o traceOptions, out io.Writer) error {
	id := o.ID
	if o.Latest {
		ins, err := c.Incidents(1)
		if err != nil {
			return err
		}
		if len(ins) == 0 {
			return errors.New("no incidents")
		}
		id = ins[0].ID
	}
	d, err := c.Incident(id)
	if err != nil {
		return fmt.Errorf("incident %d: %w", id, err)
	}
	in := trace.Inputs{Incident: d, Search: o.Search}
	if in.Events, err = c.Events("", 1000); err != nil {
		return err
	}
	if in.Reads, err = trace.LoadReads(o.Reads); err != nil {
		return err
	}
	for _, m := range o.Manifests {
		if es, err := readManifest(m); err == nil {
			in.Manifest = append(in.Manifest, es...)
		}
	}
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok {
			in.Env = append(in.Env, k)
		}
	}
	// Honey values are recognized by salted fingerprint, so the report can redact them
	// without trace ever holding them (needs an admin key; else span text is withheld).
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	salt := hex.EncodeToString(b)
	if fr, err := c.Fingerprints(salt); err == nil {
		set := token.FingerprintSet{}
		for _, fp := range fr.Fingerprints {
			set.Add(fp)
		}
		in.Matcher = token.NewMatcher(salt, set)
	}
	if o.GitHub {
		in.GitHub = o.ghBody
	}
	r := trace.Run(in)
	rep := trace.Report(r)
	if o.Report != "" {
		if err := os.WriteFile(o.Report, []byte(rep), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(out, "report written to %s\n\n", o.Report)
	}
	fmt.Fprint(out, rep)
	fmt.Fprintf(out, "\n(read logs: %d file(s), %d reads; searched: %s)\n", len(o.Reads), len(in.Reads), strings.Join(o.Search, ", "))
	if !o.Quarantine {
		return nil
	}
	if r.Poisoned == nil {
		return errors.New("nothing to quarantine: the poisoned input wasn't recorded")
	}
	if !o.Yes {
		fmt.Fprintf(out, "\nQuarantine %s? Type yes: ", r.Poisoned.Located)
		line, _ := bufio.NewReader(o.In).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			fmt.Fprintln(out, "not quarantined")
			return nil
		}
	}
	did, err := trace.Quarantine(r.Poisoned, o.run)
	if err != nil {
		return fmt.Errorf("quarantine: %w", err)
	}
	fmt.Fprintln(out, did)
	return nil
}
