package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// RelayState is the server's position in its relay's envelopes (docs/M25-relay.md §4).
type RelayState struct {
	Source      string // which relay the cursor belongs to (its poll URL)
	Cursor      int64
	Dropped     int64
	LastOK      time.Time
	LastError   string
	LastErrorAt time.Time
}

const relaySchema = `
CREATE TABLE IF NOT EXISTS relay_state (
  id            INTEGER PRIMARY KEY CHECK (id = 1),
  source        TEXT NOT NULL DEFAULT '',
  cursor        INTEGER NOT NULL DEFAULT 0,
  dropped       INTEGER NOT NULL DEFAULT 0,
  last_ok       INTEGER NOT NULL DEFAULT 0,
  last_error    TEXT NOT NULL DEFAULT '',
  last_error_at INTEGER NOT NULL DEFAULT 0
);`

func msTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func timeMs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// RelayState returns the saved state, or the zero state.
func (s *Store) RelayState(ctx context.Context) (RelayState, error) {
	var r RelayState
	var ok, errAt int64
	err := s.db.QueryRowContext(ctx, `SELECT source, cursor, dropped, last_ok, last_error, last_error_at FROM relay_state WHERE id = 1`).
		Scan(&r.Source, &r.Cursor, &r.Dropped, &ok, &r.LastError, &errAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayState{}, nil
	}
	r.LastOK, r.LastErrorAt = msTime(ok), msTime(errAt)
	return r, err
}

// SaveRelayState replaces the saved state.
func (s *Store) SaveRelayState(ctx context.Context, r RelayState) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO relay_state (id, source, cursor, dropped, last_ok, last_error, last_error_at) VALUES (1, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET source = excluded.source, cursor = excluded.cursor, dropped = excluded.dropped, last_ok = excluded.last_ok,
  last_error = excluded.last_error, last_error_at = excluded.last_error_at`,
		r.Source, r.Cursor, r.Dropped, timeMs(r.LastOK), r.LastError, timeMs(r.LastErrorAt))
	return err
}
