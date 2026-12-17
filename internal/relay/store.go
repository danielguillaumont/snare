package relay

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	_ "modernc.org/sqlite"
)

// Store keeps envelopes for the Go relay in SQLite. Ids come from AUTOINCREMENT, so they only
// grow and are never reused after expiry or acknowledgement: the laptop's cursor stays valid.
type Store struct {
	db                                 *sql.DB
	MaxStored, MaxPerDay, MaxPerSource int
	now                                func() time.Time
}

const relaySchema = `
CREATE TABLE IF NOT EXISTS envelopes (
  id   INTEGER PRIMARY KEY AUTOINCREMENT,
  at   INTEGER NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
  k   TEXT PRIMARY KEY,
  day INTEGER NOT NULL,
  n   INTEGER NOT NULL
);`

// OpenStore opens or creates the relay database at path (":memory:" for tests).
func OpenStore(path string) (*Store, error) {
	dsn := path
	if path != ":memory:" {
		dsn = "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(relaySchema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, MaxStored: DefaultMaxStored, MaxPerDay: DefaultMaxPerDay, MaxPerSource: DefaultMaxPerSource, now: time.Now}, nil
}

func (s *Store) Close() error { return s.db.Close() }

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func meta(ctx context.Context, q execer, k string) (int64, error) {
	var v int64
	err := q.QueryRowContext(ctx, `SELECT v FROM meta WHERE k = ?`, k).Scan(&v)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return v, err
}

func setMeta(ctx context.Context, q execer, k string, v int64) error {
	_, err := q.ExecContext(ctx, `INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

func (s *Store) expire(ctx context.Context, q execer, now time.Time) error {
	_, err := q.ExecContext(ctx, `DELETE FROM envelopes WHERE at < ?`, now.Add(-TTL).UnixMilli())
	return err
}

// Add stores e, clipped and stamped with an id and the time, unless a cap is reached; then it
// counts a drop. It reports whether e was stored.
func (s *Store) Add(ctx context.Context, e Envelope) (bool, error) {
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.expire(ctx, tx, now); err != nil {
		return false, err
	}
	day := int64(now.Unix() / 86400)
	d, err := meta(ctx, tx, "day")
	if err != nil {
		return false, err
	}
	count, err := meta(ctx, tx, "day_count")
	if err != nil {
		return false, err
	}
	if d != day {
		count = 0
	}
	var stored int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM envelopes`).Scan(&stored); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sources WHERE day <> ?`, day); err != nil {
		return false, err
	}
	src := SourceKey(e.IP)
	var fromSrc int64
	if err := tx.QueryRowContext(ctx, `SELECT n FROM sources WHERE k = ?`, src).Scan(&fromSrc); err != nil && err != sql.ErrNoRows {
		return false, err
	}
	kept := stored < s.MaxStored && count < int64(s.MaxPerDay) && fromSrc < int64(s.MaxPerSource)
	if kept {
		if _, err := tx.ExecContext(ctx, `INSERT INTO sources (k, day, n) VALUES (?, ?, 1)
			ON CONFLICT(k) DO UPDATE SET n = n + 1`, src, day); err != nil {
			return false, err
		}
		e = Clip(e)
		e.ID, e.At = 0, time.UnixMilli(now.UnixMilli()).UTC()
		body, _ := json.Marshal(e)
		if _, err := tx.ExecContext(ctx, `INSERT INTO envelopes (at, body) VALUES (?, ?)`, now.UnixMilli(), string(body)); err != nil {
			return false, err
		}
		count++
	} else {
		dropped, err := meta(ctx, tx, "dropped")
		if err != nil {
			return false, err
		}
		if err := setMeta(ctx, tx, "dropped", dropped+1); err != nil {
			return false, err
		}
	}
	if err := setMeta(ctx, tx, "day", day); err != nil {
		return false, err
	}
	if err := setMeta(ctx, tx, "day_count", count); err != nil {
		return false, err
	}
	return kept, tx.Commit()
}

// Ack deletes the envelopes up to id, which the laptop has stored: polling after an id
// acknowledges it (docs/M27-hardening.md §2).
func (s *Store) Ack(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM envelopes WHERE id <= ?`, id)
	return err
}

// After returns up to limit envelopes with ids above after, oldest first, and the drop count.
func (s *Store) After(ctx context.Context, after int64, limit int) (Batch, error) {
	if err := s.expire(ctx, s.db, s.now().UTC()); err != nil {
		return Batch{}, err
	}
	b := Batch{Envelopes: []Envelope{}}
	var err error
	if b.Dropped, err = meta(ctx, s.db, "dropped"); err != nil {
		return Batch{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, body FROM envelopes WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return Batch{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var body string
		if err := rows.Scan(&id, &body); err != nil {
			return Batch{}, err
		}
		var e Envelope
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			return Batch{}, err
		}
		e.ID = id
		b.Envelopes = append(b.Envelopes, e)
	}
	return b, rows.Err()
}
