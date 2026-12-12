package pinlog

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// ServerStats is one server's churn (docs/M22-pin-log.md §2.3).
type ServerStats struct {
	Package         string
	Server          string
	Days            int // distinct dates with a run
	RunsOK, Runs    int
	Versions        int // distinct versions listed
	Bumps           int // version changes between consecutive listed versions
	DefinitionBumps int // bumps that changed, added or removed at least one tool
	Added, Removed  int
	Changed         int // tools whose definition changed across a bump
}

// Stats computes churn from the log and the run records.
func Stats(entries []Entry, runs []Run) []ServerStats {
	by := map[string]*ServerStats{}
	get := func(pkg string) *ServerStats {
		s := by[pkg]
		if s == nil {
			s = &ServerStats{Package: pkg}
			by[pkg] = s
		}
		return s
	}
	days := map[string]map[string]bool{}
	for _, r := range runs {
		s := get(r.Package)
		s.Runs++
		if r.Error == "" {
			s.RunsOK++
			if r.Server != "" {
				s.Server = r.Server
			}
		}
		if days[r.Package] == nil {
			days[r.Package] = map[string]bool{}
		}
		days[r.Package][r.Date] = true
	}
	// Definitions per version, versions in the order the log first saw them.
	type ver struct {
		name  string
		tools map[string]string
	}
	vers := map[string][]*ver{}
	for _, e := range entries {
		s := get(e.Package)
		if s.Server == "" {
			s.Server = e.Server
		}
		vs := vers[e.Package]
		var v *ver
		for _, x := range vs {
			if x.name == e.Version {
				v = x
			}
		}
		if v == nil {
			v = &ver{name: e.Version, tools: map[string]string{}}
			vers[e.Package] = append(vs, v)
		}
		v.tools[e.Tool] = e.FP
	}
	for pkg, vs := range vers {
		s := get(pkg)
		s.Versions = len(vs)
		for i := 1; i < len(vs); i++ {
			a, b := vs[i-1].tools, vs[i].tools
			s.Bumps++
			changed := false
			for t, fp := range b {
				old, ok := a[t]
				switch {
				case !ok:
					s.Added++
					changed = true
				case old != fp:
					s.Changed++
					changed = true
				}
			}
			for t := range a {
				if _, ok := b[t]; !ok {
					s.Removed++
					changed = true
				}
			}
			if changed {
				s.DefinitionBumps++
			}
		}
	}
	var out []ServerStats
	for pkg, s := range by {
		s.Days = len(days[pkg])
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Package < out[j].Package })
	return out
}

// Wilson is the Wilson score 95% interval for k of n.
func Wilson(k, n int) (lo, hi float64) {
	if n == 0 {
		return 0, 1
	}
	const z = 1.959963984540054
	p, fn := float64(k)/float64(n), float64(n)
	d := 1 + z*z/fn
	c := (p + z*z/(2*fn)) / d
	h := z * math.Sqrt(p*(1-p)/fn+z*z/(4*fn*fn)) / d
	return math.Max(0, c-h), math.Min(1, c+h)
}

// StatsMarkdown renders stats.md.
func StatsMarkdown(st []ServerStats, logSize int, firstDay, lastDay string) string {
	var b strings.Builder
	listed, bumps, defBumps := 0, 0, 0
	for _, s := range st {
		if s.Versions > 0 {
			listed++
		}
		bumps += s.Bumps
		defBumps += s.DefinitionBumps
	}
	fmt.Fprintf(&b, "# Snare pin log: churn\n\nGenerated from the signed log (%d entries) and the run records, %s to %s. "+
		"Method: docs/M22-pin-log.md §2.3 in the Snare repository.\n\n", logSize, firstDay, lastDay)
	fmt.Fprintf(&b, "- **Servers listed at least once:** %d of %d tried.\n", listed, len(st))
	if bumps > 0 {
		lo, hi := Wilson(defBumps, bumps)
		fmt.Fprintf(&b, "- **Version bumps that changed a tool definition:** %d of %d (%.0f%%, 95%% CI %.0f–%.0f%%).\n",
			defBumps, bumps, 100*float64(defBumps)/float64(bumps), 100*lo, 100*hi)
	} else {
		b.WriteString("- **Version bumps observed:** none yet.\n")
	}
	b.WriteString("\n| Package | Server | Days | Runs ok | Versions | Bumps | Bumps changing definitions | Tools added | removed | changed |\n|---|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range st {
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d/%d | %d | %d | %d | %d | %d | %d |\n", s.Package, mdEscape(s.Server), s.Days, s.RunsOK, s.Runs,
			s.Versions, s.Bumps, s.DefinitionBumps, s.Added, s.Removed, s.Changed)
	}
	return b.String()
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "`", "'").Replace(s)
}
