package store

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/danielguillaumont/snare/internal/seal"
)

// Token labels and memos say where a tripwire is planted. With a seal key they are stored
// sealed, bound to their tenant and token, so a copy of the database (a backup, a snapshot)
// doesn't hand an attacker the map. Design: docs/M4d-operations.md §2.

// sealedPrefix marks a sealed value. v2 is the prefix and the raw sealed bytes, stored as a
// BLOB. v1, written before 0.14, is the prefix and base64 text; it is still read, and
// SealLabels rewrites it as v2 (docs/M26-own-state.md §3).
const (
	sealedPrefix   = "sealed:v2:"
	sealedPrefixV1 = "sealed:v1:"
)

func isSealed(v string) bool {
	return strings.HasPrefix(v, sealedPrefix) || strings.HasPrefix(v, sealedPrefixV1)
}

// Placeholders for a sealed value that can't be opened: wrong or missing key, or a row that
// was tampered with or moved. The token still works and still alerts.
const (
	LabelUnreadable = "(sealed label: cannot open)"
	MemoUnreadable  = "(sealed memo: cannot open)"
)

// SealLabels turns on sealing for labels and memos written from now on, and seals any that
// are still plaintext. Call it once at startup, before serving. It returns how many tokens
// it sealed.
func (s *Store) SealLabels(ctx context.Context, sl *seal.Sealer) (int, error) {
	if sl == nil {
		return 0, fmt.Errorf("store: SealLabels needs a sealer")
	}
	s.labels.Store(sl)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id, tenant_id, label, memo FROM tokens`)
	if err != nil {
		return 0, err
	}
	type plain struct{ id, tid, label, memo string }
	var todo []plain
	for rows.Next() {
		var p plain
		if err := rows.Scan(&p.id, &p.tid, &p.label, &p.memo); err != nil {
			rows.Close()
			return 0, err
		}
		if !strings.HasPrefix(p.label, sealedPrefix) || (p.memo != "" && !strings.HasPrefix(p.memo, sealedPrefix)) {
			todo = append(todo, p) // plaintext, or sealed as v1
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, p := range todo {
		label, err := s.sealField(p.tid, p.id, "label", p.label)
		if err != nil {
			return 0, err
		}
		memo, err := s.sealField(p.tid, p.id, "memo", p.memo)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tokens SET label = ?, memo = ? WHERE id = ?`, label, memo, p.id); err != nil {
			return 0, err
		}
	}
	return len(todo), tx.Commit()
}

// sealField returns what to store for v: a v2 sealed BLOB when sealing is on, else v. A v1
// value becomes v2 with the same sealed bytes; v2 values and empty memos are left as they are.
func (s *Store) sealField(tenantID, tokenID, field, v string) (any, error) {
	if strings.HasPrefix(v, sealedPrefix) {
		return []byte(v), nil
	}
	if strings.HasPrefix(v, sealedPrefixV1) {
		b, err := base64.RawStdEncoding.DecodeString(v[len(sealedPrefixV1):])
		if err != nil {
			return v, nil // unreadable either way; leave it as it is
		}
		return append([]byte(sealedPrefix), b...), nil
	}
	sl := s.labels.Load()
	if sl == nil || v == "" {
		return v, nil
	}
	b, err := sl.Seal([]byte(v), tenantID, "token-"+field+":"+tokenID)
	if err != nil {
		return "", err
	}
	return append([]byte(sealedPrefix), b...), nil
}

// openField returns plaintext values unchanged and opens sealed ones. It never fails: a value
// that won't open becomes the placeholder.
func (s *Store) openField(tenantID, tokenID, field, v, unreadable string) string {
	if !isSealed(v) {
		return v
	}
	sl := s.labels.Load()
	if sl == nil {
		return unreadable
	}
	b := []byte(v[len(sealedPrefix):])
	if strings.HasPrefix(v, sealedPrefixV1) {
		var err error
		if b, err = base64.RawStdEncoding.DecodeString(v[len(sealedPrefixV1):]); err != nil {
			return unreadable
		}
	}
	pt, err := sl.Open(b, tenantID, "token-"+field+":"+tokenID)
	if err != nil {
		return unreadable
	}
	return string(pt)
}

func (s *Store) openToken(t Token) Token {
	t.Label = s.openField(t.TenantID, t.ID, "label", t.Label, LabelUnreadable)
	t.Memo = s.openField(t.TenantID, t.ID, "memo", t.Memo, MemoUnreadable)
	return t
}
