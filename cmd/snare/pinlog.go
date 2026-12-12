package main

// snare pinlog (docs/M22-pin-log.md): keygen, collect, append, stats, verify.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/pinlog"
)

// snapshot is what the collect job hands the publish job: data only.
type snapshot struct {
	Date    string         `json:"date"`
	Entries []pinlog.Entry `json:"entries"`
	Runs    []pinlog.Run   `json:"runs"`
}

const maxSnapshot = 64 << 20

var (
	reDay     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	rePkgName = regexp.MustCompile(`^(?:npm|pypi):[A-Za-z0-9@._/-]{1,214}$`)
	reVer     = regexp.MustCompile(`^[0-9A-Za-z.+_-]{0,64}$`)
)

func pinlogCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: snare pinlog keygen|collect|append|stats|verify (docs/M22-pin-log.md)")
	}
	fs := flag.NewFlagSet("pinlog "+args[0], flag.ExitOnError)
	switch args[0] {
	case "keygen":
		out := fs.String("out", "", "file to write the private key to (mode 0600); the public key is printed")
		_ = fs.Parse(args[1:])
		if *out == "" {
			return errors.New("-out is required: the private key is never printed")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return nil
	case "collect":
		servers := fs.String("servers", "pinlog/servers.json", "servers to list")
		only := fs.String("only", "", "list just this package (CI runs one package per job)")
		out := fs.String("out", "snapshot.json", "observations for the publish job")
		_ = fs.Parse(args[1:])
		b, err := os.ReadFile(*servers)
		if err != nil {
			return err
		}
		var list []pinlog.Server
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("%s: %w", *servers, err)
		}
		if *only != "" {
			var one []pinlog.Server
			for _, s := range list {
				if s.Package == *only {
					one = append(one, s)
				}
			}
			if len(one) != 1 {
				return fmt.Errorf("-only %q: not in %s", *only, *servers)
			}
			list = one
		}
		day := time.Now().UTC().Format("2006-01-02")
		es, runs := pinlog.Collect(context.Background(), list, pinlog.PublicRegistry(&http.Client{Timeout: 30 * time.Second}), day)
		ok := 0
		for _, r := range runs {
			status := "ok"
			if r.Error != "" {
				status = r.Error
			} else {
				ok++
			}
			fmt.Printf("%-55s %-12s %3d tools  %s\n", r.Package, r.Version, r.Tools, status)
		}
		fmt.Printf("\n%d of %d servers listed, %d tool definitions\n", ok, len(runs), len(es))
		sb, _ := json.MarshalIndent(snapshot{Date: day, Entries: es, Runs: runs}, "", " ")
		return os.WriteFile(*out, sb, 0o644)
	case "append":
		dir := fs.String("dir", "pinlog-out", "the log's directory (entries.jsonl, checkpoint, runs.jsonl, stats.md)")
		snaps := fs.String("snapshots", "snapshots", "directory of snapshots from snare pinlog collect -only, one package each")
		servers := fs.String("servers", "pinlog/servers.json", "the curated list: a snapshot for any other package is refused")
		_ = fs.Parse(args[1:])
		return pinlogAppend(*dir, *snaps, *servers, os.Getenv("PINLOG_SIGNING_KEY"), time.Now().UTC(), os.Stdout)
	case "stats":
		dir := fs.String("dir", "pinlog-out", "the log's directory")
		_ = fs.Parse(args[1:])
		return writeStats(*dir)
	case "verify":
		url := fs.String("url", pinlog.DefaultURL, "where the log is published")
		key := fs.String("key", pinlog.PublicKey, "the log's public key (base64)")
		_ = fs.Parse(args[1:])
		c, err := pinlog.NewClient(*url, *key, "")
		if err != nil {
			return err
		}
		if err := c.Refresh(context.Background()); err != nil {
			return err
		}
		fmt.Printf("verified: %d entries, signed by %s\n", c.Size(), *key)
		return nil
	}
	return fmt.Errorf("unknown pinlog command %q", args[0])
}

// readSnapshot parses the collect job's output as untrusted data (docs/M22-pin-log.md §2.2).
func readSnapshot(path string) (snapshot, error) {
	var s snapshot
	f, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSnapshot+1))
	if err != nil {
		return s, err
	}
	if len(b) > maxSnapshot {
		return s, errors.New("snapshot too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("snapshot: %w", err)
	}
	if !reDay.MatchString(s.Date) {
		return s, fmt.Errorf("snapshot: date %q", s.Date)
	}
	for i, e := range s.Entries {
		if e.FirstSeen != "" {
			return s, fmt.Errorf("snapshot entry %d: first_seen is set by the log", i+1)
		}
		if err := e.Valid(); err != nil {
			return s, fmt.Errorf("snapshot entry %d: %w", i+1, err)
		}
	}
	for i, r := range s.Runs {
		if r.Date != s.Date || !rePkgName.MatchString(r.Package) || !reVer.MatchString(r.Version) || len(r.Server) > 128 ||
			strings.ContainsFunc(r.Server+r.Error, func(c rune) bool { return c < 0x20 || c == 0x7f }) || len(r.Error) > 300 || r.Tools < 0 {
			return s, fmt.Errorf("snapshot run %d: invalid", i+1)
		}
	}
	return s, nil
}

func signingKey(b64 string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	switch {
	case err != nil:
		return nil, errors.New("PINLOG_SIGNING_KEY is not base64")
	case len(b) == ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case len(b) == ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	}
	return nil, errors.New("PINLOG_SIGNING_KEY: want an Ed25519 seed (snare pinlog keygen)")
}

// readSnapshots reads one snapshot per collect job. Each job ran one package's code, so each
// snapshot may speak only for that package, and only for a package on the curated list: a
// malicious package can then misreport itself, never another server (docs/M22-pin-log.md §2.2).
func readSnapshots(dir, serversPath string) (snapshot, error) {
	var all snapshot
	b, err := os.ReadFile(serversPath)
	if err != nil {
		return all, err
	}
	var list []pinlog.Server
	if err := json.Unmarshal(b, &list); err != nil {
		return all, err
	}
	curated := map[string]bool{}
	for _, s := range list {
		curated[s.Package] = true
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*", "*.json"))
	more, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	paths = append(paths, more...)
	if len(paths) == 0 {
		return all, fmt.Errorf("no snapshots under %s", dir)
	}
	for _, p := range paths {
		s, err := readSnapshot(p)
		if err != nil {
			return all, fmt.Errorf("%s: %w", p, err)
		}
		if len(s.Runs) != 1 || !curated[s.Runs[0].Package] {
			return all, fmt.Errorf("%s: want exactly one run, for a package in %s", p, serversPath)
		}
		pkg := s.Runs[0].Package
		for _, e := range s.Entries {
			if e.Package != pkg {
				return all, fmt.Errorf("%s: the %s job reported an entry for %s", p, pkg, e.Package)
			}
		}
		if all.Date == "" {
			all.Date = s.Date
		} else if s.Date != all.Date {
			return all, fmt.Errorf("%s: snapshots from different days", p)
		}
		all.Entries = append(all.Entries, s.Entries...)
		all.Runs = append(all.Runs, s.Runs...)
	}
	return all, nil
}

func pinlogAppend(dir, snapDir, serversPath, keyB64 string, now time.Time, out io.Writer) error {
	if keyB64 == "" {
		return errors.New("PINLOG_SIGNING_KEY is not set")
	}
	priv, err := signingKey(keyB64)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	snap, err := readSnapshots(snapDir, serversPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	l := &pinlog.Log{}
	entries, eErr := os.ReadFile(filepath.Join(dir, "entries.jsonl"))
	note, nErr := os.ReadFile(filepath.Join(dir, "checkpoint"))
	switch {
	case eErr == nil && nErr == nil:
		if l, err = pinlog.Verify(entries, note, pub, nil); err != nil {
			return fmt.Errorf("the existing log doesn't verify under this key: %w", err)
		}
	case errors.Is(eErr, os.ErrNotExist) && errors.Is(nErr, os.ErrNotExist):
		fmt.Fprintln(out, "starting a new log")
	default:
		return errors.New("the log directory has entries.jsonl or checkpoint but not both")
	}
	before := l.Checkpoint
	n, refused, err := l.Append(snap.Entries, snap.Date)
	if err != nil {
		return err
	}
	if len(refused) > 0 {
		bad := map[string]bool{}
		for _, e := range refused {
			bad[e.Package] = true
			fmt.Fprintf(out, "refused: %s claims server name %q, which belongs to another package\n", e.Package, e.Server)
		}
		for i, r := range snap.Runs {
			if bad[r.Package] {
				snap.Runs[i].Error, snap.Runs[i].Tools = "refused: server name belongs to another package", 0
			}
		}
	}
	signed := l.Head(now).Sign(priv)
	// Check our own output the way every client will, including that it only grew.
	var prev *pinlog.Checkpoint
	if before.Root != nil {
		prev = &before
	}
	if _, err := pinlog.Verify(l.EntriesFile(), signed, pub, prev); err != nil {
		return fmt.Errorf("refusing to publish a log that doesn't verify: %w", err)
	}
	var runs bytes.Buffer
	for _, r := range snap.Runs {
		b, _ := json.Marshal(r)
		runs.Write(append(b, '\n'))
	}
	rf, err := os.OpenFile(filepath.Join(dir, "runs.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = rf.Write(runs.Bytes())
	if cerr := rf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for name, b := range map[string][]byte{
		"entries.jsonl": l.EntriesFile(),
		"checkpoint":    signed,
		"key.txt":       []byte(base64.StdEncoding.EncodeToString(pub) + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "appended %d new definitions; the log has %d\n", n, len(l.Entries))
	return writeStats(dir)
}

func writeStats(dir string) error {
	entries, err := os.ReadFile(filepath.Join(dir, "entries.jsonl"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	es, _, err := pinlog.ParseEntries(entries)
	if err != nil {
		return err
	}
	var runs []pinlog.Run
	rb, _ := os.ReadFile(filepath.Join(dir, "runs.jsonl"))
	first, last := "", ""
	for _, line := range bytes.Split(rb, []byte("\n")) {
		var r pinlog.Run
		if json.Unmarshal(line, &r) == nil && r.Package != "" {
			runs = append(runs, r)
			if first == "" || r.Date < first {
				first = r.Date
			}
			if r.Date > last {
				last = r.Date
			}
		}
	}
	md := pinlog.StatsMarkdown(pinlog.Stats(es, runs), len(es), first, last)
	return os.WriteFile(filepath.Join(dir, "stats.md"), []byte(md), 0o644)
}
