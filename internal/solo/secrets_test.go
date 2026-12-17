package solo

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docs/M26-own-state.md §3: keys live in snare.db as raw bytes; server.conf holds settings.

func TestIsSecret(t *testing.T) {
	for k, want := range map[string]bool{
		"SNARE_KEY": true, "SNARE_ADMIN_KEY": true, "SNARE_SEAL_KEY": true, "SNARE_RELAY_KEY": true,
		KeyViewerKey: true, "SNARE_WEBHOOK_SECRET": true,
		"SNARE_DB": false, "SNARE_RELAY_URL": false, "SNARE_HTTP_ADDR": false, KeyMode: false, "SNARE_KEYS": false,
	} {
		if IsSecret(k) != want {
			t.Errorf("IsSecret(%s) = %v", k, !want)
		}
	}
}

func TestSaveKeepsKeysOutOfTheFile(t *testing.T) {
	p := At(t.TempDir())
	e := NewEnv(p, DefaultBasePort, "")
	e[KeyViewerKey] = "snk_" + strings.Repeat("v", 32) // not hex: stored as raw bytes
	e["SNARE_RELAY_KEY"] = strings.Repeat("ab", 32)
	if err := Save(p, e); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(p.Env)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range e {
		if IsSecret(k) && (bytes.Contains(conf, []byte(k)) || bytes.Contains(conf, []byte(v))) {
			t.Errorf("server.conf holds %s", k)
		}
	}
	if !bytes.Contains(conf, []byte("SNARE_HTTP_ADDR=")) {
		t.Fatalf("settings missing from server.conf:\n%s", conf)
	}
	// No hex or base64 run of 40+ in the database files: the keys are raw bytes.
	run := regexp.MustCompile(`[0-9a-fA-F]{40,}|[A-Za-z0-9+/]{40,}`)
	for _, f := range []string{p.DB, p.DB + "-wal"} {
		if b, err := os.ReadFile(f); err == nil {
			if m := run.Find(b); m != nil {
				t.Errorf("%s holds a %d-character run", filepath.Base(f), len(m))
			}
		}
	}

	got, from, err := ReadEnv(p)
	if err != nil || from != p.Env {
		t.Fatal(from, err)
	}
	for k, v := range e {
		if got[k] != v {
			t.Errorf("%s: read %q, wrote %q", k, got[k], v)
		}
	}
}

// A 0.13 server.conf holds its keys: it still reads, and Save moves them to the database.
func TestOldServerConfStillReadsAndMoves(t *testing.T) {
	p := At(t.TempDir())
	e := NewEnv(p, DefaultBasePort, "")
	if err := e.Write(p.Env); err != nil { // 0.13's format
		t.Fatal(err)
	}
	got, _, err := ReadEnv(p)
	if err != nil || got["SNARE_ADMIN_KEY"] != e["SNARE_ADMIN_KEY"] {
		t.Fatalf("0.13 file: %v %q", err, got["SNARE_ADMIN_KEY"])
	}
	if !HasSecretsInFile(p) {
		t.Fatal("HasSecretsInFile = false for a 0.13 file")
	}
	if err := Save(p, got); err != nil {
		t.Fatal(err)
	}
	if HasSecretsInFile(p) {
		t.Fatal("keys still in server.conf after Save")
	}
	again, _, _ := ReadEnv(p)
	if again["SNARE_KEY"] != e["SNARE_KEY"] || again["SNARE_SEAL_KEY"] != e["SNARE_SEAL_KEY"] {
		t.Fatal("keys changed by the move")
	}
}

// serve -env reads server.conf with LoadEnv; FillSecrets adds the keys from the database it names.
func TestFillSecrets(t *testing.T) {
	p := At(t.TempDir())
	e := NewEnv(p, DefaultBasePort, "")
	if err := Save(p, e); err != nil {
		t.Fatal(err)
	}
	f, err := LoadEnv(p.Env)
	if err != nil {
		t.Fatal(err)
	}
	if f["SNARE_KEY"] != "" {
		t.Fatal("key in the file")
	}
	if err := FillSecrets(f); err != nil {
		t.Fatal(err)
	}
	if f["SNARE_KEY"] != e["SNARE_KEY"] {
		t.Fatal("FillSecrets didn't fill SNARE_KEY")
	}
	// A value already in the env (a variable, an old file) wins over the database.
	f2 := Env{"SNARE_DB": p.DB, "SNARE_KEY": "override"}
	if err := FillSecrets(f2); err != nil || f2["SNARE_KEY"] != "override" {
		t.Fatalf("override lost: %v %q", err, f2["SNARE_KEY"])
	}
	// No database yet: nothing to fill, and no file is created.
	none := Env{"SNARE_DB": filepath.Join(t.TempDir(), "absent.db")}
	if err := FillSecrets(none); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(none["SNARE_DB"]); !os.IsNotExist(err) {
		t.Fatal("FillSecrets created the database")
	}
}
