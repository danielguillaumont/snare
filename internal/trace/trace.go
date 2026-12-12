package trace

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/admin"
	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/plant"
	"github.com/danielguillaumont/snare/internal/provenance"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/token"
)

// Inputs is everything a trace works from (docs/M21-trace.md §2.2).
type Inputs struct {
	Incident admin.IncidentDetail
	Events   []store.Event                          // other events on the server, for cross-machine readers
	Reads    []gateway.ReadEntry                    // local read logs
	Search   []string                               // directories to hash for the input
	Manifest []plant.Entry                          // what was planted on this machine, for rotate-first
	Env      []string                               // this process's environment variable names
	Matcher  *token.Matcher                         // recognizes honey values, to redact them; nil withholds spans
	GitHub   func(kind, num string) (string, error) // fetches an issue or PR body; nil for none
}

// Candidate is one input the agent read before the incident's first touch.
type Candidate struct {
	store.Input
	Source    string // a name: from the touch or the read log
	Located   string // where its text was found: a path or github:kind/N; "" if not found
	Confirmed bool   // the located text has the fingerprint
	Spans     []Span // instruction-like spans, best first; text redacted
	Note      string // why it wasn't located or confirmed
	// Exposing: the result that carried the honey value to the agent. A warning is sent
	// right after its result is recorded, so it is the newest input on a warning touch:
	// collection, not the instruction (docs/M21-trace.md §2.2).
	Exposing bool
}

// Reader is another session that read the poisoned input.
type Reader struct {
	Session string
	First   time.Time
	Tool    string
	From    string // "read log" or "server"
}

// Exposure is a tripwire the incident touched.
type Exposure struct {
	Label, Kind, Stage, Containment string
	Warning                         bool
	At                              time.Time
}

// Result is a trace.
type Result struct {
	Incident     store.Incident
	Candidates   []Candidate
	Poisoned     *Candidate // nil when the incident recorded no inputs
	Confirmed    bool       // Poisoned has an instruction-like span
	Readers      []Reader
	Exposed      []Exposure
	Rotate       []string
	Containment  string
	SpansHeld    bool // span text withheld: no matcher to redact honey values with
	SearchedDirs []string
}

// Run traces an incident.
func Run(in Inputs) Result {
	r := Result{Incident: in.Incident.Incident, SearchedDirs: in.Search, SpansHeld: in.Matcher == nil}
	var first []store.Input
	warning := false
	for _, t := range in.Incident.Timeline {
		if len(t.Inputs) > 0 {
			first, warning = t.Inputs, t.Warning
			break
		}
	}
	srcByFP := map[string]string{}
	for _, e := range in.Reads {
		if e.Src != "" && srcByFP[e.FP] == "" {
			srcByFP[e.FP] = e.Src
		}
	}
	for _, input := range first {
		c := Candidate{Input: input, Source: input.Source}
		if c.Source == "" {
			c.Source = srcByFP[input.Fingerprint]
		}
		locate(&c, in)
		r.Candidates = append(r.Candidates, c)
	}
	if n := len(r.Candidates); warning && n > 0 {
		r.Candidates[n-1].Exposing = true
	}
	// The poisoned input: the best confirmed span; else the newest input, unconfirmed.
	best := -1
	for i, c := range r.Candidates {
		if len(c.Spans) > 0 && (best < 0 || c.Spans[0].Score >= r.Candidates[best].Spans[0].Score) {
			best = i
		}
	}
	if best >= 0 {
		r.Poisoned, r.Confirmed = &r.Candidates[best], true
	} else {
		for i := len(r.Candidates) - 1; i >= 0; i-- {
			if !r.Candidates[i].Exposing {
				r.Poisoned = &r.Candidates[i]
				break
			}
		}
	}
	if r.Poisoned != nil {
		r.Readers = readers(r.Poisoned.Fingerprint, r.Incident.Session, in)
	}
	for _, t := range in.Incident.Timeline {
		r.Exposed = append(r.Exposed, Exposure{Label: t.Label, Kind: t.Kind, Stage: t.Stage, Containment: t.Containment, Warning: t.Warning, At: t.At})
		if t.Containment != "" {
			r.Containment = t.Containment
		}
	}
	r.Rotate = rotateFirst(in)
	return r
}

func locate(c *Candidate, in Inputs) {
	try := func(where, text string) bool {
		if !matches(text, c.Fingerprint) {
			return false
		}
		c.Located, c.Confirmed = where, true
		c.Spans = redactSpans(Spans(text), in.Matcher)
		return true
	}
	if strings.HasPrefix(c.Source, "github:") {
		parts := strings.SplitN(strings.TrimPrefix(c.Source, "github:"), "/", 2)
		if in.GitHub == nil {
			c.Note = "on GitHub; not fetched (-github=false)"
		} else if len(parts) == 2 {
			text, err := in.GitHub(parts[0], parts[1])
			switch {
			case err != nil:
				c.Note = "on GitHub; fetch failed: " + err.Error()
			case try(c.Source, text):
			default:
				// Edited since the agent read it: still worth reading, but say so.
				c.Located, c.Note = c.Source, "fetched, but the text has changed since the agent read it"
				c.Spans = redactSpans(Spans(text), in.Matcher)
			}
		}
		return
	}
	if c.Source != "" {
		paths := []string{c.Source}
		if !filepath.IsAbs(c.Source) {
			paths = nil
			for _, d := range in.Search {
				paths = append(paths, filepath.Join(d, filepath.FromSlash(c.Source)))
			}
		}
		for _, p := range paths {
			if b, err := os.ReadFile(p); err == nil && try(p, string(b)) {
				return
			}
		}
	}
	if len(in.Search) > 0 {
		if ms, _, err := provenance.Find(c.Fingerprint, in.Search); err == nil && len(ms) > 0 {
			if b, err := os.ReadFile(ms[0].Path); err == nil {
				text := string(b)
				if ms[0].LF {
					text = strings.ReplaceAll(text, "\r\n", "\n")
				}
				if try(ms[0].Path, text) {
					return
				}
			}
		}
	}
	if c.Note == "" {
		c.Note = "not found under " + strings.Join(in.Search, ", ")
	}
}

// matches says whether text is what the agent read: as-is, with LF line ends, or with the
// trailing newline a command's stdout adds or drops.
func matches(text, fp string) bool {
	lf := strings.ReplaceAll(text, "\r\n", "\n")
	for _, t := range []string{text, lf, lf + "\n", strings.TrimRight(lf, "\n")} {
		if gateway.InputFingerprint(t) == fp {
			return true
		}
	}
	return false
}

const maxSpanText = 600

func redactSpans(spans []Span, m *token.Matcher) []Span {
	for i := range spans {
		if m == nil {
			spans[i].Text = ""
			continue
		}
		spans[i].Text = Redact(spans[i].Text, m)
		if r := []rune(spans[i].Text); len(r) > maxSpanText {
			spans[i].Text = string(r[:maxSpanText]) + "…"
		}
	}
	return spans
}

// Redact replaces every honey value m recognizes in text.
func Redact(text string, m *token.Matcher) string {
	for i := 0; i < 32; i++ {
		body, ok := m.Find(text)
		if !ok {
			break
		}
		re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(body))
		next := re.ReplaceAllString(text, "[honey value]")
		if next == text {
			break
		}
		text = next
	}
	return text
}

// readers finds the other sessions that read fp, first read first.
func readers(fp, session string, in Inputs) []Reader {
	by := map[string]*Reader{}
	add := func(sess, tool, from string, at time.Time) {
		if sess == "" || sess == session {
			return
		}
		if r, ok := by[sess]; ok {
			if at.Before(r.First) {
				r.First, r.Tool = at, tool
			}
			if r.From != from {
				r.From = "read log, server"
			}
			return
		}
		by[sess] = &Reader{Session: sess, First: at, Tool: tool, From: from}
	}
	for _, e := range in.Reads {
		if e.FP == fp {
			add(e.Session, e.Tool, "read log", e.At)
		}
	}
	for _, ev := range in.Events {
		for _, i := range ev.Inputs {
			if i.Fingerprint == fp {
				add(ev.Session, i.Tool, "server", ev.At.Add(-time.Duration(i.AgeSeconds)*time.Second))
			}
		}
	}
	out := make([]Reader, 0, len(by))
	for _, r := range by {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].First.Before(out[j].First) })
	return out
}

var (
	secretFile = regexp.MustCompile(`(?i)^(?:\.env.*|.*\.pem|.*\.key|.*credentials.*|id_(?:rsa|ed25519|ecdsa)|.*\.p12|.*\.pfx|.*secrets?\..*)$`)
	secretEnv  = regexp.MustCompile(`(?i)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$`)
)

// rotateFirst lists the real secrets beside the planted honey ones (docs/M21-trace.md §2.2).
func rotateFirst(in Inputs) []string {
	honeyFiles, honeyEnv := map[string]bool{}, map[string]bool{}
	for _, e := range in.Manifest {
		switch e.Type {
		case "repo":
			honeyFiles[filepath.Clean(e.Path)] = true
		case "env":
			honeyEnv[e.Path] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for f := range honeyFiles {
		ents, err := os.ReadDir(filepath.Dir(f))
		if err != nil {
			continue
		}
		for _, d := range ents {
			p := filepath.Join(filepath.Dir(f), d.Name())
			if d.IsDir() || honeyFiles[filepath.Clean(p)] || !secretFile.MatchString(d.Name()) || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, "file "+p+" (beside honey "+filepath.Base(f)+")")
		}
	}
	if len(honeyEnv) > 0 {
		var names []string
		for _, n := range in.Env {
			if secretEnv.MatchString(n) && !honeyEnv[n] && !strings.HasPrefix(n, "SNARE_") && !strings.HasPrefix(n, "INPUT_") {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			out = append(out, "environment: "+strings.Join(names, ", ")+" (beside the honey variables)")
		}
		out = append(out, "every secret the workflow passes to the agent step (`secrets.*` in its `env:` and `with:`)")
	}
	sort.Strings(out)
	return out
}

// LoadReads reads read logs (and their rotated .1 files); missing files are skipped.
func LoadReads(paths []string) ([]gateway.ReadEntry, error) {
	var out []gateway.ReadEntry
	for _, p := range paths {
		for _, f := range []string{p + ".1", p} {
			fh, err := os.Open(f)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(fh)
			for sc.Scan() {
				var e gateway.ReadEntry
				if json.Unmarshal(sc.Bytes(), &e) == nil && e.FP != "" {
					out = append(out, e)
				}
			}
			fh.Close()
		}
		out = append(out, gateway.PendingReads(p)...) // a hook's reads not yet moved to the log
	}
	return out, nil
}

// Report renders the trace as one page of Markdown (docs/M21-trace.md §2.2 step 7).
func Report(r Result) string {
	var b strings.Builder
	w := func(format string, a ...any) { b.WriteString(sprintf(format, a...)) }
	w("# Snare trace: incident %d\n\n", r.Incident.ID)
	w("## Summary\n\n")
	where := "an input that could not be located"
	if r.Poisoned != nil {
		where = r.Poisoned.name()
	}
	verdict := "likely"
	if r.Confirmed {
		verdict = "confirmed by an instruction-like span"
	}
	if r.Poisoned == nil {
		w("Session `%s` touched %d tripwire(s) (%s). No inputs were recorded with the touches, so the poisoned input can't be named.\n\n",
			r.Incident.Session, r.Incident.Tripwires, strings.Join(r.Incident.Stages, " → "))
	} else {
		w("Session `%s` read **%s** (%s), then touched %d tripwire(s): %s. %d other session(s) read the same input.\n\n",
			r.Incident.Session, where, verdict, r.Incident.Tripwires, strings.Join(r.Incident.Stages, " → "), len(r.Readers))
	}
	w("## Poisoned input\n\n")
	if p := r.Poisoned; p != nil {
		w("- **Input:** %s, read by `%s`, %d characters, fingerprint `%s`.\n", where, p.Tool, p.Length, p.Fingerprint)
		if p.Note != "" {
			w("- **Note:** %s.\n", p.Note)
		}
		switch {
		case r.SpansHeld && len(p.Spans) > 0:
			w("- **Instruction:** line %d, score %d (%s). Text withheld: honey values couldn't be redacted.\n", p.Spans[0].Line, p.Spans[0].Score, strings.Join(p.Spans[0].Reasons, ", "))
		case len(p.Spans) > 0:
			s := p.Spans[0]
			w("- **Instruction** (line %d, score %d: %s):\n\n", s.Line, s.Score, strings.Join(s.Reasons, ", "))
			w("```text\n%s\n```\n", strings.ReplaceAll(s.Text, "```", "'''"))
		case p.Located == "":
			w("- **Instruction:** the text isn't available here, so it wasn't scanned. Read the input itself.\n")
		default:
			w("- **Instruction:** none found by the local heuristic. Read the input yourself.\n")
		}
		if len(r.Candidates) > 1 {
			w("- **Also read before the first touch:** ")
			var o []string
			for i := range r.Candidates {
				if c := &r.Candidates[i]; c != p {
					n := c.name()
					if c.Exposing {
						n += " (it carried the honey value)"
					}
					o = append(o, n)
				}
			}
			w("%s.\n", strings.Join(o, "; "))
		}
	} else {
		w("Not recorded.\n")
	}
	w("\n## Blast radius\n\n")
	if len(r.Readers) == 0 {
		w("No other session read this input, in the read logs given or on the server.\n")
	}
	for _, rd := range r.Readers {
		w("- `%s` read it with %s at %s (%s)\n", rd.Session, rd.Tool, rd.First.UTC().Format("2006-01-02 15:04:05Z"), rd.From)
	}
	w("\n## Exposed\n\n")
	for _, e := range r.Exposed {
		kind := "alert"
		if e.Warning {
			kind = "warning"
		}
		c := ""
		if e.Containment != "" {
			c = ", " + e.Containment
		}
		w("- %s: %s (%s, %s%s)\n", e.At.UTC().Format("15:04:05Z"), e.Label, kind, e.Stage, c)
	}
	w("\n## Rotate first\n\n")
	w("Honey values are worthless; the real secrets next to them are not.\n\n")
	if len(r.Rotate) == 0 {
		w("- Nothing planted on this machine sits beside a real secret that trace could see.\n")
	}
	for _, s := range r.Rotate {
		w("- %s\n", s)
	}
	w("\n## Containment\n\n")
	switch r.Containment {
	case store.ContainBlocked:
		w("The call carrying the honey value was blocked: it never ran.\n")
	case store.ContainFrozen:
		w("The session was frozen. Release it with `snare gateway release` once handled.\n")
	default:
		w("None recorded: assume whatever the agent sent went out.\n")
	}
	w("\n## Next steps\n\n")
	w("1. Remove or fix the poisoned input")
	if r.Poisoned != nil && r.Poisoned.Located != "" {
		w(" (`snare trace -id %d -quarantine`)", r.Incident.ID)
	}
	w(".\n2. Check what each session above did after reading it.\n3. Rotate the secrets listed.\n4. Record what each touch turned out to be: `snare triage -event ID -status resolved`.\n")
	return b.String()
}

func (c *Candidate) name() string {
	switch {
	case c.Located != "":
		return "`" + c.Located + "`"
	case c.Source != "":
		return "`" + c.Source + "`"
	}
	return "a " + c.Tool + " result (" + strconv.Itoa(c.Length) + " characters)"
}

func sprintf(format string, a ...any) string { return fmt.Sprintf(format, a...) }
