package noise

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/store"
)

var day0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func at(d, h int) time.Time { return day0.AddDate(0, 0, d).Add(time.Duration(h) * time.Hour) }

func reads(d int, session string, n int) []gateway.ReadEntry {
	var out []gateway.ReadEntry
	for i := 0; i < n; i++ {
		out = append(out, gateway.ReadEntry{At: at(d, 9), Session: session, Tool: "Read", FP: "f", N: 10})
	}
	return out
}

func fixture() ([]store.Event, []store.Token, []gateway.ReadEntry) {
	toks := []store.Token{
		{ID: "exp", Kind: store.KindExposure, Label: `hook honey: C:\Users\someone\acme-secret-project\.env.legacy`},
		{ID: "hc", Kind: "honey_credential", Label: "hook honey: /home/someone/acme/.aws/credentials"},
		{ID: "hb", Kind: store.KindHeartbeat, Label: "gateway heartbeat"},
		{ID: "pl", Kind: store.KindPinLog, Label: "gateway pin log: gw.json"},
	}
	var rd []gateway.ReadEntry
	rd = append(rd, reads(0, "s1", 100)...)
	rd = append(rd, reads(0, "s2", 50)...)
	rd = append(rd, reads(2, "s3", 850)...)
	rd = append(rd, gateway.ReadEntry{At: day0.AddDate(0, 0, -40), Session: "old", FP: "f"}) // outside the window
	evs := []store.Event{
		{ID: 1, TokenID: "exp", At: at(0, 10), Warning: true, Session: "s1", Status: store.StatusFalsePositive, TriageNote: "I asked the agent to\nfix the env | loader", SourceIP: "203.0.113.9", Detail: "Read C:/Users/someone/acme"},
		{ID: 2, TokenID: "exp", At: at(0, 11), Warning: true, Session: "s1", Status: store.StatusAcknowledged},
		{ID: 3, TokenID: "pl", At: at(2, 10), Warning: true, Session: "s3", Status: store.StatusResolved},
		{ID: 4, TokenID: "hc", At: at(2, 12), Session: "s3", Status: store.StatusFalsePositive}, // an alert, no note
		{ID: 5, TokenID: "hb", At: at(2, 12)},                                           // heartbeats are ignored
		{ID: 6, TokenID: "exp", At: at(1, 12), Warning: true, Status: store.StatusOpen}, // a day without activity data
		{ID: 7, TokenID: "hc", At: at(2, 13), Muted: true},
		{ID: 8, TokenID: "exp", At: day0.AddDate(0, 0, -5), Warning: true}, // before the window
	}
	return evs, toks, rd
}

func TestBuildCounts(t *testing.T) {
	evs, toks, rd := fixture()
	r := Build(evs, toks, rd, day0, at(2, 0), time.UTC)
	if len(r.Days) != 3 || r.From != "2026-12-01" || r.To != "2026-12-03" {
		t.Fatalf("window %s..%s, %d days", r.From, r.To, len(r.Days))
	}
	d0, d1, d2 := r.Days[0], r.Days[1], r.Days[2]
	if d0.Results != 150 || d0.Sessions != 2 || d0.Warnings != 2 || d0.FalsePositives != 1 || d0.Alerts != 0 {
		t.Errorf("day 0: %+v", d0)
	}
	if d1.Active() || d1.Warnings != 1 || r.OutsideActivity != 1 {
		t.Errorf("day 1: %+v, outside %d", d1, r.OutsideActivity)
	}
	if d2.Results != 850 || d2.Sessions != 1 || d2.Warnings != 1 || d2.Alerts != 1 || d2.Muted != 1 || d2.FalsePositives != 1 {
		t.Errorf("day 2: %+v", d2)
	}
	if r.Results != 1000 || r.Sessions != 3 || r.WarnedSessions != 2 || r.Warnings != 4 || r.Alerts != 1 || r.FPWarnings != 1 || r.FPAlerts != 1 || r.Muted != 1 {
		t.Errorf("totals: %+v", r)
	}
	if r.ByKind[store.KindExposure] != [2]int{3, 0} || r.ByKind["honey_credential"] != [2]int{0, 1} || r.ByKind[store.KindPinLog] != [2]int{1, 0} {
		t.Errorf("by kind: %v", r.ByKind)
	}
	if len(r.Untriaged) != 1 || r.Untriaged[0] != 6 || len(r.Unexplained) != 1 || r.Unexplained[0] != 4 {
		t.Errorf("untriaged %v, unexplained %v", r.Untriaged, r.Unexplained)
	}
	if r.OldestRead != "2026-10-22" {
		t.Errorf("oldest read %s", r.OldestRead)
	}
}

func TestMarkdownIsPublishable(t *testing.T) {
	evs, toks, rd := fixture()
	md := Build(evs, toks, rd, day0, at(2, 0), time.UTC).Markdown()
	for _, want := range []string{
		"**Active days:** 2 of 3",
		"1000 tool results in 3 sessions",
		"4, 4.00 per 1,000 tool results",
		"2 of 3 (67%, Wilson 95% CI 21–94%)",
		"**Alerts:** 1; 1 triaged false positive",
		"| 2026-12-02 | – | – | 1 | 0 | 0 |",
		"| `exposure_signal` | 3 | 0 |",
		"I asked the agent to fix the env \\| loader",
		"hook honey: .env.legacy",
		"hook honey: credentials",
		"_no note_",
		"not final",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	for _, leak := range []string{"someone", "acme", "203.0.113", "Read C:", "s1", "s3"} {
		if strings.Contains(md, leak) {
			t.Errorf("report leaks %q:\n%s", leak, md)
		}
	}
	if strings.Contains(md, "2026-11-26") {
		t.Error("an event before the window was counted")
	}
}

func TestFinal(t *testing.T) {
	evs, toks, rd := fixture()
	r := Build(evs, toks, rd, day0, at(2, 0), time.UTC)
	err := r.Final()
	if !errors.Is(err, ErrNotFinal) || !strings.Contains(err.Error(), "1 untriaged (events 6)") || !strings.Contains(err.Error(), "without a note (events 4)") {
		t.Fatalf("final: %v", err)
	}
	evs[3].TriageNote = "the test suite reads the fixture credentials file on purpose"
	evs[5].Status = store.StatusAcknowledged
	if err := Build(evs, toks, rd, day0, at(2, 0), time.UTC).Final(); err != nil {
		t.Fatal(err)
	}
}

func TestBaseLabel(t *testing.T) {
	for in, want := range map[string]string{
		`hook honey: C:\a\b\.env`:  "hook honey: .env",
		"canary: /x/y/z/":          "canary: z",
		"gateway decoy: read_file": "gateway decoy: read_file",
		"plain":                    "plain",
	} {
		if got := baseLabel(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
