package server

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/danielguillaumont/snare/internal/listener"
	"github.com/danielguillaumont/snare/internal/relay"
	"github.com/danielguillaumont/snare/internal/store"
)

// relayPoller collects envelopes from the relay and replays them through the HTTP listener's
// matching (docs/M25-relay.md §4). The cursor lives in the store, so a restart neither loses
// nor repeats envelopes.
type relayPoller struct {
	client relay.Client
	match  *listener.HTTP
	st     *store.Store
	log    *slog.Logger
	// notify, if set, tells the user the relay dropped requests (at most once an hour).
	notify func(ctx context.Context, dropped int64) error
	now    func() time.Time
	stop   chan struct{}
	wg     sync.WaitGroup
}

// maxReplayTries is how many polls retry an envelope whose replay failed before it is skipped
// (docs/M27-hardening.md §2). A replay fails when the local database does: busy, full disk.
const maxReplayTries = 3

// dropNoticeEvery spaces notifications about drops at the relay.
const dropNoticeEvery = time.Hour

func startRelayPoller(c relay.Client, h *listener.HTTP, st *store.Store, every time.Duration, log *slog.Logger,
	notify func(context.Context, int64) error) *relayPoller {
	p := &relayPoller{client: c, match: h, st: st, log: log, notify: notify, stop: make(chan struct{})}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			p.once()
			select {
			case <-p.stop:
				return
			case <-t.C:
			}
		}
	}()
	return p
}

func (p *relayPoller) clock() time.Time {
	if p.now != nil {
		return p.now().UTC()
	}
	return time.Now().UTC()
}

func (p *relayPoller) close() {
	close(p.stop)
	p.wg.Wait()
}

// once polls until the relay has nothing newer, or fails.
func (p *relayPoller) once() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	go func() {
		select {
		case <-p.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	st, err := p.st.RelayState(ctx)
	if err != nil {
		p.log.Error("relay: state", "err", err)
		return
	}
	if st.Source != p.client.URL { // a different relay: its ids start over
		st = store.RelayState{Source: p.client.URL}
	}
	for {
		b, err := p.client.Fetch(ctx, st.Cursor)
		if err != nil {
			if ctx.Err() != nil {
				return // shutting down
			}
			st.LastError, st.LastErrorAt = err.Error(), time.Now().UTC()
			p.log.Warn("relay: poll failed", "err", err)
			if err := p.st.SaveRelayState(context.Background(), st); err != nil {
				p.log.Error("relay: state", "err", err)
			}
			return
		}
		retry := false
		for _, e := range b.Envelopes {
			if e.ID <= st.Cursor {
				continue // already replayed
			}
			if err := p.match.Replay(ctx, e); err != nil {
				st.ReplayFailures++
				if st.ReplayFailures < maxReplayTries {
					// The cursor stays before it, so the relay keeps it for the next poll.
					p.log.Warn("relay: record hit failed; will retry", "envelope", e.ID, "try", st.ReplayFailures, "err", err)
					retry = true
					break
				}
				st.Skipped++
				p.log.Error("relay: record hit failed; envelope skipped", "envelope", e.ID, "tries", st.ReplayFailures, "err", err)
			}
			st.ReplayFailures = 0
			st.Cursor = e.ID
		}
		now := p.clock()
		if b.Dropped > st.Dropped {
			p.log.Warn("relay: envelopes dropped at the relay", "dropped", b.Dropped)
			if p.notify != nil && now.Sub(st.DropNoticeAt) >= dropNoticeEvery {
				if err := p.notify(ctx, b.Dropped-st.Dropped); err != nil {
					p.log.Warn("relay: drop notification", "err", err)
				} else {
					st.DropNoticeAt = now
				}
			}
		}
		st.Dropped, st.LastOK, st.LastError = b.Dropped, now, ""
		if err := p.st.SaveRelayState(ctx, st); err != nil {
			p.log.Error("relay: state", "err", err)
			return
		}
		if retry || len(b.Envelopes) < relay.MaxBatch {
			return
		}
	}
}
