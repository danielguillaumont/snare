package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// docs/M27-hardening.md §5: versioned, transactional migrations with a backup.

func pragmaVersion(t *testing.T, s *Store) int {
	t.Helper()
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// as013 rewrites a database into the 0.13 layout: no version, hashes as hex text.
func as013(t *testing.T, s *Store) {
	t.Helper()
	for _, q := range []string{
		`UPDATE api_keys SET hash = lower(hex(hash))`,
		`UPDATE audit_log SET prev_hash = lower(hex(prev_hash)), hash = lower(hex(hash))`,
		`PRAGMA user_version = 0`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// openRaw opens a database without migrating it.
func openRaw(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return &Store{db: db}, nil
}

func TestSchemaVersionIsRecorded(t *testing.T) {
	if v := pragmaVersion(t, open(t)); v != SchemaVersion {
		t.Fatalf("user_version %d, want %d", v, SchemaVersion)
	}
}

func TestUpgradeBacksUpFirst(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "snare.db")
	s, _ := Open(path)
	tn, _ := s.Operator().CreateTenant(WithActor(ctx, "operator"), "T")
	plain, _, _ := s.Operator().CreateAPIKey(ctx, tn.ID, RoleViewer)
	as013(t, s)
	s.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if pragmaVersion(t, s) != SchemaVersion {
		t.Fatal("version not bumped")
	}
	if _, err := s.Authenticate(ctx, plain); err != nil {
		t.Fatalf("key after upgrade: %v", err)
	}
	bak := path + ".bak-v0"
	if _, err := os.Stat(bak); err != nil {
		t.Fatalf("no backup at %s: %v", bak, err)
	}
	old, err := openRaw(bak)
	if err != nil {
		t.Fatal(err)
	}
	var kind string
	_ = old.db.QueryRow(`SELECT typeof(hash) FROM api_keys LIMIT 1`).Scan(&kind)
	if v := pragmaVersion(t, old); v != 0 || kind != "text" {
		t.Fatalf("backup is not the 0.13 database: version %d, hash %s", v, kind)
	}
	old.Close()
	// A fresh database needs no backup.
	fresh := filepath.Join(t.TempDir(), "fresh.db")
	f, _ := Open(fresh)
	f.Close()
	if _, err := os.Stat(fresh + ".bak-v0"); !os.IsNotExist(err) {
		t.Fatalf("backup of an empty database: %v", err)
	}
}

func TestRefusesANewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snare.db")
	s, _ := Open(path)
	_, _ = s.db.Exec(`PRAGMA user_version = ` + strconv.Itoa(SchemaVersion+1))
	s.Close()
	_, err := Open(path)
	if err == nil || !strings.Contains(err.Error(), "newer") || !strings.Contains(err.Error(), strconv.Itoa(SchemaVersion+1)) {
		t.Fatalf("opened a newer database: %v", err)
	}
}

func TestMalformedRowsFailTheMigrationWhole(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "snare.db")
	s, _ := Open(path)
	tn, _ := s.Operator().CreateTenant(WithActor(ctx, "operator"), "T")
	_, _, _ = s.Operator().CreateAPIKey(ctx, tn.ID, RoleViewer)
	_, _, _ = s.Operator().CreateAPIKey(ctx, tn.ID, RoleViewer)
	as013(t, s)
	if _, err := s.db.Exec(`UPDATE api_keys SET hash = 'not-hex' WHERE rowid = (SELECT min(rowid) FROM api_keys)`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("migration over a malformed hash: %v", err)
	}
	// Nothing was half-converted: every hash is still text, and the version is still 0.
	s, err := openRaw(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var blobs int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE typeof(hash) <> 'text'`).Scan(&blobs)
	if blobs != 0 || pragmaVersion(t, s) != 0 {
		t.Fatalf("partial migration: %d blobs, version %d", blobs, pragmaVersion(t, s))
	}
}
