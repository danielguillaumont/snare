package main

// snare noise (docs/M23-dogfood.md): warnings and alerts per day against the tool results
// Snare watched, with every false positive explained.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/danielguillaumont/snare/internal/noise"
	"github.com/danielguillaumont/snare/internal/store"
	"github.com/danielguillaumont/snare/internal/trace"
)

type eventLister interface {
	EventsFiltered(f store.EventFilter, limit int) ([]store.Event, error)
	Tokens() ([]store.Token, error)
}

// eventsSince pages through events, newest first, until one is older than since.
func eventsSince(c eventLister, since time.Time) ([]store.Event, error) {
	var out []store.Event
	var before int64
	for {
		evs, err := c.EventsFiltered(store.EventFilter{BeforeID: before}, 1000)
		if err != nil {
			return nil, err
		}
		for _, e := range evs {
			if e.At.Before(since) {
				return out, nil
			}
			out = append(out, e)
		}
		if len(evs) == 0 {
			return out, nil
		}
		next := evs[len(evs)-1].ID
		if before != 0 && next >= before {
			return nil, errors.New("events: the server ignored the before cursor (upgrade it to 0.11 or later)")
		}
		before = next
	}
}

type noiseOptions struct {
	Days   int
	Since  string
	Reads  []string
	Report string
	Final  bool
	Now    time.Time
	Loc    *time.Location
}

func noiseCmd(args []string) error {
	fs := flag.NewFlagSet("noise", flag.ExitOnError)
	days := fs.Int("days", 30, "length of the window in days, ending today")
	since := fs.String("since", "", "first day of the window, YYYY-MM-DD (default: -days before today)")
	reads := fs.String("reads", "", "comma-separated read logs (default: this machine's, found beside planted configs)")
	report := fs.String("report", "", "write the report to this Markdown file (default: print it)")
	final := fs.Bool("final", false, "refuse unless every warning and alert is triaged and every false positive has a note")
	_ = fs.Parse(args)
	o := noiseOptions{Days: *days, Since: *since, Reads: splitList(*reads), Report: *report, Final: *final, Now: time.Now(), Loc: time.Local}
	if len(o.Reads) == 0 {
		dirs := []string{"."}
		if dir, err := soloDir(); err == nil {
			dirs = append([]string{dir}, dirs...)
		}
		o.Reads = discoverReadLogs(dirs)
	}
	return runNoise(client(), o, os.Stdout)
}

func runNoise(c eventLister, o noiseOptions, out io.Writer) error {
	if o.Days < 1 || o.Days > 366 {
		return errors.New("-days: 1 to 366")
	}
	y, m, d := o.Now.In(o.Loc).Date()
	to := time.Date(y, m, d, 0, 0, 0, 0, o.Loc)
	from := to.AddDate(0, 0, 1-o.Days)
	if o.Since != "" {
		t, err := time.ParseInLocation("2006-01-02", o.Since, o.Loc)
		if err != nil || t.After(to) {
			return errors.New("-since: a day, YYYY-MM-DD, not in the future")
		}
		from = t
	}
	evs, err := eventsSince(c, from)
	if err != nil {
		return err
	}
	toks, err := c.Tokens()
	if err != nil {
		return err
	}
	rd, err := trace.LoadReads(o.Reads)
	if err != nil {
		return err
	}
	if len(rd) == 0 {
		fmt.Fprintln(out, "warning: no read logs found, so no day has activity data; pass -reads, or plant with -read-log (M21)")
	}
	r := noise.Build(evs, toks, rd, from, to, o.Loc)
	if o.Final {
		if err := r.Final(); err != nil {
			return err
		}
	}
	md := r.Markdown()
	if o.Report == "" {
		_, err := io.WriteString(out, md)
		return err
	}
	if err := os.WriteFile(o.Report, []byte(md), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s: %d warnings, %d alerts over %d tool results\n", o.Report, r.Warnings, r.Alerts, r.Results)
	return nil
}
