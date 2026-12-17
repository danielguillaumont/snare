package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/seal"
)

func sealer(t *testing.T, b byte) *seal.Sealer {
	t.Helper()
	s, err := seal.New(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rawLabel(t *testing.T, s *Store, id string) (label, memo string) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT label, memo FROM tokens WHERE id = ?`, id).Scan(&label, &memo); err != nil {
		t.Fatal(err)
	}
	return
}

func TestSealedLabelsRoundTripAndAreNotStoredInPlaintext(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if n, err := s.SealLabels(ctx, sealer(t, 1)); err != nil || n != 0 {
		t.Fatalf("empty store: %d %v", n, err)
	}
	v := s.Tenant(DefaultTenant)
	const label, memo = "billing-svc/.env: PAYMENTS_API_KEY", "planted by ops, ticket 812"
	if err := v.CreateToken(ctx, Token{ID: "tok_1", Kind: "honey_credential", Label: label, Memo: memo}); err != nil {
		t.Fatal(err)
	}
	_ = v.CreateToken(ctx, Token{ID: "tok_2", Kind: "canary_url", Label: "no memo"})

	rl, rm := rawLabel(t, s, "tok_1")
	if !strings.HasPrefix(rl, sealedPrefix) || !strings.HasPrefix(rm, sealedPrefix) ||
		strings.Contains(rl, "billing") || strings.Contains(rm, "ticket") {
		t.Fatalf("stored in the clear: %q %q", rl, rm)
	}
	if _, rm2 := rawLabel(t, s, "tok_2"); rm2 != "" {
		t.Fatalf("empty memo sealed: %q", rm2)
	}

	got, err := v.GetToken(ctx, "tok_1")
	if err != nil || got.Label != label || got.Memo != memo {
		t.Fatalf("GetToken: %+v %v", got, err)
	}
	list, _ := v.ListTokens(ctx)
	if len(list) != 2 {
		t.Fatalf("ListTokens: %+v", list)
	}
	for _, tk := range list {
		if strings.HasPrefix(tk.Label, sealedPrefix) {
			t.Fatalf("ListTokens returned a sealed label: %+v", tk)
		}
	}
	tok, ev, found, _, err := s.RecordHit(ctx, Event{TokenID: "tok_1", Channel: "http", SourceIP: "192.0.2.7", At: time.Now()}, true)
	if err != nil || !found || tok.Label != label {
		t.Fatalf("RecordHit: %+v %v", tok, err)
	}
	if tok2, _, _, err := s.Outbox().AlertData(ctx, ev.ID); err != nil || tok2.Label != label || tok2.Memo != memo {
		t.Fatalf("AlertData: %+v %v", tok2, err)
	}
	_, ev2, _, _, _ := s.RecordHit(ctx, Event{TokenID: "tok_2", Channel: "http", SourceIP: "192.0.2.7", At: time.Now()}, true)
	c, err := s.Outbox().Related(ctx, ev2, time.Hour, 5)
	if err != nil || c.Tripwires != 2 || len(c.Related) != 1 || c.Related[0].Label != label {
		t.Fatalf("Related: %+v %v", c, err)
	}
}

func TestSealLabelsMigratesPlaintextRowsOnce(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	v := s.Tenant(DefaultTenant)
	_ = v.CreateToken(ctx, Token{ID: "old_1", Kind: "x", Label: "legacy label", Memo: "legacy memo"})
	_ = v.CreateToken(ctx, Token{ID: "old_2", Kind: "x", Label: "legacy two"})
	if l, _ := rawLabel(t, s, "old_1"); l != "legacy label" {
		t.Fatalf("without a sealer labels are stored as written: %q", l)
	}
	sl := sealer(t, 2)
	if n, err := s.SealLabels(ctx, sl); err != nil || n != 2 {
		t.Fatalf("migrated %d, %v", n, err)
	}
	if l, m := rawLabel(t, s, "old_1"); !strings.HasPrefix(l, sealedPrefix) || !strings.HasPrefix(m, sealedPrefix) {
		t.Fatalf("not migrated: %q %q", l, m)
	}
	if n, err := s.SealLabels(ctx, sl); err != nil || n != 0 {
		t.Fatalf("second run sealed %d again, %v", n, err)
	}
	if got, _ := v.GetToken(ctx, "old_1"); got.Label != "legacy label" || got.Memo != "legacy memo" {
		t.Fatalf("after migration: %+v", got)
	}
}

// A sealed label is bound to its tenant and token: copying it onto another row, by a bug or
// by someone with write access, gives the placeholder, not the other tripwire's location.
func TestSealedLabelIsBoundToItsTokenAndTenant(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if _, err := s.SealLabels(ctx, sealer(t, 3)); err != nil {
		t.Fatal(err)
	}
	op := s.Operator()
	ta, _ := op.CreateTenant(ctx, "A")
	tb, _ := op.CreateTenant(ctx, "B")
	a, b := s.Tenant(ta.ID), s.Tenant(tb.ID)
	_ = a.CreateToken(ctx, Token{ID: "tok_a", Kind: "x", Label: "A's secret placement"})
	_ = a.CreateToken(ctx, Token{ID: "tok_a2", Kind: "x", Label: "A's other"})
	_ = b.CreateToken(ctx, Token{ID: "tok_b", Kind: "x", Label: "B's"})
	sealedA, _ := rawLabel(t, s, "tok_a")
	for _, id := range []string{"tok_a2", "tok_b"} {
		if _, err := s.db.Exec(`UPDATE tokens SET label = ? WHERE id = ?`, sealedA, id); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := a.GetToken(ctx, "tok_a2"); got.Label != LabelUnreadable {
		t.Fatalf("moved within tenant: %q", got.Label)
	}
	if got, _ := b.GetToken(ctx, "tok_b"); got.Label != LabelUnreadable {
		t.Fatalf("moved across tenants: %q", got.Label)
	}
	if got, _ := a.GetToken(ctx, "tok_a"); got.Label != "A's secret placement" {
		t.Fatalf("original: %q", got.Label)
	}
}

// With the wrong key (or none), a touch is still recorded and still alerts; only the
// description is lost.
func TestWrongSealKeyStillRecordsAndAlerts(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s1.SealLabels(ctx, sealer(t, 4))
	_ = s1.Tenant(DefaultTenant).CreateToken(ctx, Token{ID: "tok_1", Kind: "x", Label: "where it is", Memo: "m"})
	s1.Close()

	for name, setup := range map[string]func(*Store){
		"wrong key": func(s *Store) { _, _ = s.SealLabels(ctx, sealer(t, 5)) },
		"no key":    func(*Store) {},
	} {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		setup(s)
		tok, ev, found, queued, err := s.RecordHit(ctx, Event{TokenID: "tok_1", Channel: "http", SourceIP: "192.0.2.1", At: time.Now()}, true)
		if err != nil || !found || !queued || tok.Label != LabelUnreadable || tok.Memo != MemoUnreadable || tok.Kind != "x" {
			t.Fatalf("%s: %+v found=%v queued=%v %v", name, tok, found, queued, err)
		}
		if tok2, _, ok, err := s.Outbox().AlertData(ctx, ev.ID); err != nil || !ok || tok2.Label != LabelUnreadable {
			t.Fatalf("%s: AlertData %+v %v", name, tok2, err)
		}
		s.Close()
	}
}

// docs/M26-own-state.md §3: a database from before 0.14 holds hex hashes and v1 (base64)
// sealed labels. Opening it converts both to BLOBs; keys still authenticate, the audit chain
// still verifies, and labels still open.
func TestOldEncodingsMigrate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sl := sealer(t, 7)
	if _, err := s.SealLabels(ctx, sl); err != nil {
		t.Fatal(err)
	}
	op := s.Operator()
	tn, _ := op.CreateTenant(WithActor(ctx, "operator"), "Old")
	plain, _, err := op.CreateAPIKey(ctx, tn.ID, RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Tenant(DefaultTenant).CreateToken(ctx, Token{ID: "tok_old", Kind: "api_key", Label: "repo app: .env", Memo: "m"}); err != nil {
		t.Fatal(err)
	}
	// Rewrite everything in the 0.13 encodings.
	var label, memo []byte
	_ = s.db.QueryRow(`SELECT label, memo FROM tokens WHERE id = 'tok_old'`).Scan(&label, &memo)
	v1 := func(b []byte) string {
		return sealedPrefixV1 + base64.RawStdEncoding.EncodeToString(b[len(sealedPrefix):])
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE api_keys SET hash = lower(hex(hash))`, nil},
		{`UPDATE audit_log SET prev_hash = lower(hex(prev_hash)), hash = lower(hex(hash))`, nil},
		{`UPDATE tokens SET label = ?, memo = ? WHERE id = 'tok_old'`, []any{v1(label), v1(memo)}},
		{`PRAGMA user_version = 0`, nil}, // 0.13 recorded no version
	} {
		if _, err := s.db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range []string{`SELECT typeof(hash) FROM api_keys LIMIT 1`, `SELECT typeof(hash) FROM audit_log LIMIT 1`} {
		var typ string
		if err := s.db.QueryRow(q).Scan(&typ); err != nil || typ != "blob" {
			t.Fatalf("%s: %s %v", q, typ, err)
		}
	}
	if _, err := s.Authenticate(ctx, plain); err != nil {
		t.Fatalf("old key after migration: %v", err)
	}
	if _, _, err := s.Operator().VerifyAudit(ctx); err != nil {
		t.Fatalf("audit chain after migration: %v", err)
	}
	// v1 labels open before SealLabels runs, and become v2 BLOBs when it does.
	if _, err := s.SealLabels(ctx, sl); err != nil {
		t.Fatal(err)
	}
	tk, err := s.Tenant(DefaultTenant).GetToken(ctx, "tok_old")
	if err != nil || tk.Label != "repo app: .env" || tk.Memo != "m" {
		t.Fatalf("label after migration: %+v %v", tk, err)
	}
	var typ string
	_ = s.db.QueryRow(`SELECT typeof(label) FROM tokens WHERE id = 'tok_old'`).Scan(&typ)
	if typ != "blob" {
		t.Fatalf("label stored as %s", typ)
	}
}
