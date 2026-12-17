package solo

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	_ "modernc.org/sqlite"
)

// Solo mode's keys live in snare.db as raw bytes, not in server.conf as text, so a hunt that
// reads file contents finds no key-shaped string in Snare's state (docs/M26-own-state.md §3).
// It does not stop a process that knows Snare: it can open the database too (§1).

const secretsSchema = `CREATE TABLE IF NOT EXISTS secrets (
  name  TEXT PRIMARY KEY,
  enc   TEXT NOT NULL,
  value BLOB NOT NULL
)`

// IsSecret reports whether an env variable holds a key: its name ends in _KEY or _SECRET.
func IsSecret(name string) bool {
	return strings.HasSuffix(name, "_KEY") || strings.HasSuffix(name, "_SECRET")
}

// Save writes the env: its keys into the database (e["SNARE_DB"], else p.DB) and the rest into
// p.Env. Keys are written first, so a server started from the new file finds them.
func Save(p Paths, e Env) error {
	dbPath := e["SNARE_DB"]
	if dbPath == "" {
		dbPath = p.DB
	}
	secrets := map[string]string{}
	settings := Env{}
	for k, v := range e {
		if IsSecret(k) {
			if v != "" {
				secrets[k] = v
			}
		} else {
			settings[k] = v
		}
	}
	if len(secrets) > 0 {
		if err := writeSecrets(dbPath, secrets); err != nil {
			return err
		}
	}
	return settings.Write(p.Env)
}

// FillSecrets adds the keys stored in the database e["SNARE_DB"] names, for those e lacks. A
// value already in e wins. A missing database or table is not an error.
func FillSecrets(e Env) error {
	dbPath := e["SNARE_DB"]
	if dbPath == "" {
		return nil
	}
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	got, err := readSecrets(dbPath)
	if err != nil {
		return err
	}
	for k, v := range got {
		if e[k] == "" {
			e[k] = v
		}
	}
	return nil
}

// HasSecretsInFile reports whether p.Env still holds a key (written before 0.14).
func HasSecretsInFile(p Paths) bool {
	e, err := LoadEnv(p.Env)
	if err != nil {
		return false
	}
	for k, v := range e {
		if IsSecret(k) && v != "" {
			return true
		}
	}
	return false
}

func openSecrets(path string, readOnly bool) (*sql.DB, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)"
	if readOnly {
		dsn += "&mode=ro"
	} else {
		dsn += "&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func writeSecrets(path string, secrets map[string]string) error {
	db, err := openSecrets(path, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(secretsSchema); err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for k, v := range secrets {
		enc, raw := "raw", []byte(v)
		if b, err := hex.DecodeString(v); err == nil && len(b) > 0 && hex.EncodeToString(b) == v {
			enc, raw = "hex", b // lowercase hex round-trips exactly
		}
		if _, err := tx.Exec(`INSERT INTO secrets (name, enc, value) VALUES (?, ?, ?)
ON CONFLICT(name) DO UPDATE SET enc = excluded.enc, value = excluded.value`, k, enc, raw); err != nil {
			return fmt.Errorf("secrets: %w", err)
		}
	}
	return tx.Commit()
}

func readSecrets(path string) (map[string]string, error) {
	db, err := openSecrets(path, true)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name, enc, value FROM secrets`)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return nil, nil
		}
		return nil, fmt.Errorf("secrets: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, enc string
		var v []byte
		if err := rows.Scan(&name, &enc, &v); err != nil {
			return nil, err
		}
		switch enc {
		case "hex":
			out[name] = hex.EncodeToString(v)
		case "raw":
			out[name] = string(v)
		default:
			return nil, fmt.Errorf("secrets: %s: unknown encoding %q", name, enc)
		}
	}
	return out, rows.Err()
}
