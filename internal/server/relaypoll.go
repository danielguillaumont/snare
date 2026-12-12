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
	stop   chan struct{}
	wg     sync.WaitGroup
}

func startRelayPoller(c relay.Client, h *listener.HTTP, st *store.Store, every time.Duration, log *slog.Logger) *relayPoller {
	p := &relayPoller{client: c, match: h, st: st, log: log, stop: make(chan struct{})}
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
		for _, e := range b.Envelopes {
			if e.ID <= st.Cursor {
				continue // already replayed
			}
			if err := p.match.Replay(ctx, e); err != nil {
				p.log.Error("relay: record hit", "envelope", e.ID, "err", err)
			}
			st.Cursor = e.ID
		}
		if b.Dropped > st.Dropped {
			p.log.Warn("relay: envelopes dropped at the relay", "dropped", b.Dropped)
		}
		st.Dropped, st.LastOK, st.LastError = b.Dropped, time.Now().UTC(), ""
		if err := p.st.SaveRelayState(ctx, st); err != nil {
			p.log.Error("relay: state", "err", err)
			return
		}
		if len(b.Envelopes) < relay.MaxBatch {
			return
		}
	}
}
