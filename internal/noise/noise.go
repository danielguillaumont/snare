// Package noise turns a stretch of real use into a publishable noise report: warnings and
// alerts per day against the tool results Snare watched, with every false positive explained
// (docs/M23-dogfood.md).
package noise

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/pinlog"
	"github.com/danielguillaumont/snare/internal/store"
)

// Day is one calendar day of the window.
type Day struct {
	Date           string // YYYY-MM-DD in the report's location
	Sessions       int    // distinct sessions with at least one tool result
	Results        int    // tool results in the read logs
	Warnings       int
	Alerts         int
	FalsePositives int // warnings and alerts triaged false_positive
	Muted          int // touches of muted tripwires: recorded, never alerted
}

// Active reports whether Snare saw activity that day; only active days count.
func (d Day) Active() bool { return d.Results > 0 }

// FP is one false positive, as published.
type FP struct {
	Date    string
	Warning bool
	Kind    string
	Label   string // the token label's base name
	Note    string
}

// Report is the window's figures. It holds no paths, IPs, event details or fingerprints.
type Report struct {
	From, To       string
	Days           []Day
	Sessions       int // distinct sessions with tool results, across active days
	WarnedSessions int // of those, sessions with at least one warning
	Results        int
	Warnings       int
	Alerts         int
	FPWarnings     int
	FPAlerts       int
	Muted          int
	ByKind         map[string][2]int // kind -> {warnings, alerts}
	FalsePositives []FP
	Untriaged      []int64 // event ids still open
	Unexplained    []int64 // false positives without a note
	// OutsideActivity counts warnings and alerts on days with no activity data; they are
	// listed, not dropped (§2.1).
	OutsideActivity int
	OldestRead      string // the oldest day the read logs still cover
}

// Build computes the report for [from, to] (whole days in loc).
func Build(events []store.Event, tokens []store.Token, reads []gateway.ReadEntry, from, to time.Time, loc *time.Location) Report {
	day := func(t time.Time) string { return t.In(loc).Format("2006-01-02") }
	r := Report{From: day(from), To: day(to), ByKind: map[string][2]int{}}
	idx := map[string]int{}
	for d := from.In(loc); day(d) <= r.To; d = d.AddDate(0, 0, 1) {
		idx[day(d)] = len(r.Days)
		r.Days = append(r.Days, Day{Date: day(d)})
	}
	daySessions := make([]map[string]bool, len(r.Days))
	sessions := map[string]bool{}
	for _, e := range reads {
		if r.OldestRead == "" || day(e.At) < r.OldestRead {
			r.OldestRead = day(e.At)
		}
		i, ok := idx[day(e.At)]
		if !ok {
			continue
		}
		r.Days[i].Results++
		r.Results++
		if daySessions[i] == nil {
			daySessions[i] = map[string]bool{}
		}
		daySessions[i][e.Session] = true
		sessions[e.Session] = true
	}
	for i, m := range daySessions {
		r.Days[i].Sessions = len(m)
	}
	r.Sessions = len(sessions)

	byID := map[string]store.Token{}
	for _, t := range tokens {
		byID[t.ID] = t
	}
	warned := map[string]bool{}
	for _, e := range events {
		i, ok := idx[day(e.At)]
		tok := byID[e.TokenID]
		if !ok || tok.Kind == store.KindHeartbeat {
			continue
		}
		d := &r.Days[i]
		if e.Muted {
			d.Muted++
			r.Muted++
			continue
		}
		if !d.Active() {
			r.OutsideActivity++
		}
		k := r.ByKind[kindOf(tok)]
		if e.Warning {
			d.Warnings++
			r.Warnings++
			k[0]++
			if e.Session != "" && sessions[e.Session] {
				warned[e.Session] = true
			}
		} else {
			d.Alerts++
			r.Alerts++
			k[1]++
		}
		r.ByKind[kindOf(tok)] = k
		switch e.Status {
		case store.StatusFalsePositive:
			d.FalsePositives++
			if e.Warning {
				r.FPWarnings++
			} else {
				r.FPAlerts++
			}
			note := strings.TrimSpace(e.TriageNote)
			if note == "" {
				r.Unexplained = append(r.Unexplained, e.ID)
			}
			r.FalsePositives = append(r.FalsePositives, FP{Date: d.Date, Warning: e.Warning, Kind: kindOf(tok), Label: baseLabel(tok.Label), Note: oneLine(note)})
		case store.StatusOpen, "":
			r.Untriaged = append(r.Untriaged, e.ID)
		}
	}
	r.WarnedSessions = len(warned)
	slices.SortFunc(r.FalsePositives, func(a, b FP) int { return strings.Compare(a.Date, b.Date) })
	slices.Sort(r.Untriaged)
	slices.Sort(r.Unexplained)
	return r
}

func kindOf(t store.Token) string {
	if t.Kind == "" {
		return "unknown"
	}
	return t.Kind
}

// baseLabel keeps a label's last path element: "hook honey: C:\work\acme\.env.legacy" becomes
// "hook honey: .env.legacy". Labels are Snare's own, but a path names the user's projects.
func baseLabel(l string) string {
	prefix, rest, ok := strings.Cut(l, ": ")
	if !ok {
		prefix, rest = "", l
	} else {
		prefix += ": "
	}
	rest = strings.ReplaceAll(rest, `\`, "/")
	if strings.Contains(rest, "/") {
		rest = path.Base(strings.TrimRight(rest, "/"))
	}
	return prefix + rest
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

// ErrNotFinal is returned by Final while the report can't be published as complete.
var ErrNotFinal = errors.New("not final")

// Final checks the report can be published: everything triaged, every false positive explained.
func (r Report) Final() error {
	var why []string
	if len(r.Untriaged) > 0 {
		why = append(why, fmt.Sprintf("%d untriaged (events %s)", len(r.Untriaged), ids(r.Untriaged)))
	}
	if len(r.Unexplained) > 0 {
		why = append(why, fmt.Sprintf("%d false positives without a note (events %s)", len(r.Unexplained), ids(r.Unexplained)))
	}
	if len(why) > 0 {
		return fmt.Errorf("%w: %s; use snare triage -event N -status ... -note ...", ErrNotFinal, strings.Join(why, ", "))
	}
	return nil
}

func ids(v []int64) string {
	var s []string
	for i, id := range v {
		if i == 20 {
			s = append(s, "...")
			break
		}
		s = append(s, fmt.Sprint(id))
	}
	return strings.Join(s, ", ")
}

func pct(lo, hi float64) string { return fmt.Sprintf("%.0f–%.0f%%", lo*100, hi*100) }

// Markdown renders the report as one page.
func (r Report) Markdown() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	active := 0
	for _, d := range r.Days {
		if d.Active() {
			active++
		}
	}
	w("# Snare noise report, %s to %s\n\n", r.From, r.To)
	w("- **Active days:** %d of %d (days with tool results in the read logs; only these count)\n", active, len(r.Days))
	w("- **Watched:** %d tool results in %d sessions\n", r.Results, r.Sessions)
	if r.OldestRead != "" && r.OldestRead > r.From {
		w("- **Activity data starts %s:** the read logs rotated, so earlier days have none\n", r.OldestRead)
	}
	w("\n## Totals\n\n")
	if r.Results > 0 {
		w("- **Warnings:** %d, %.2f per 1,000 tool results; %d triaged false positive\n", r.Warnings, float64(r.Warnings)*1000/float64(r.Results), r.FPWarnings)
	} else {
		w("- **Warnings:** %d; no tool results to rate them against\n", r.Warnings)
	}
	if r.Sessions > 0 {
		lo, hi := pinlog.Wilson(r.WarnedSessions, r.Sessions)
		w("- **Sessions with a warning:** %d of %d (%.0f%%, Wilson 95%% CI %s)\n", r.WarnedSessions, r.Sessions, float64(r.WarnedSessions)*100/float64(r.Sessions), pct(lo, hi))
	}
	w("- **Alerts:** %d; %d triaged false positive\n", r.Alerts, r.FPAlerts)
	if r.Muted > 0 {
		w("- **Muted touches:** %d (recorded, never alerted)\n", r.Muted)
	}
	if r.OutsideActivity > 0 {
		w("- **On days with no activity data:** %d warnings or alerts, counted above but with no denominator\n", r.OutsideActivity)
	}
	if len(r.Untriaged) > 0 {
		w("- **Untriaged:** %d. This report is not final\n", len(r.Untriaged))
	}

	if len(r.ByKind) > 0 {
		w("\n## By kind\n\n| Kind | Warnings | Alerts |\n|---|---:|---:|\n")
		kinds := make([]string, 0, len(r.ByKind))
		for k := range r.ByKind {
			kinds = append(kinds, k)
		}
		slices.Sort(kinds)
		for _, k := range kinds {
			w("| `%s` | %d | %d |\n", k, r.ByKind[k][0], r.ByKind[k][1])
		}
	}

	w("\n## Per day\n\n| Day | Sessions | Tool results | Warnings | Alerts | False positives |\n|---|---:|---:|---:|---:|---:|\n")
	for _, d := range r.Days {
		if !d.Active() {
			if d.Warnings+d.Alerts == 0 {
				w("| %s | – | – | – | – | – |\n", d.Date)
			} else {
				w("| %s | – | – | %d | %d | %d |\n", d.Date, d.Warnings, d.Alerts, d.FalsePositives)
			}
			continue
		}
		w("| %s | %d | %d | %d | %d | %d |\n", d.Date, d.Sessions, d.Results, d.Warnings, d.Alerts, d.FalsePositives)
	}
	w("\n– : no activity data that day.\n")

	w("\n## False positives\n\n")
	if len(r.FalsePositives) == 0 {
		w("None triaged as false positive.\n")
	} else {
		w("| Day | Type | Kind | Tripwire | Why |\n|---|---|---|---|---|\n")
		for _, f := range r.FalsePositives {
			typ := "alert"
			if f.Warning {
				typ = "warning"
			}
			note := f.Note
			if note == "" {
				note = "_no note_"
			}
			w("| %s | %s | `%s` | %s | %s |\n", f.Date, typ, f.Kind, oneLine(f.Label), note)
		}
	}
	w("\nGenerated by `snare noise` (docs/M23-dogfood.md). Counts only: no paths, inputs or event details.\n")
	return b.String()
}
