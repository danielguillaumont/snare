package relay

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckNameRefusesTells(t *testing.T) {
	for _, n := range []string{"orders-api", "billing-edge-2"} {
		if err := CheckName(n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, n := range []string{"snare-relay", "my-honeypot", "canary", "Billing", "a_b", ""} {
		if CheckName(n) == nil {
			t.Errorf("accepted %q", n)
		}
	}
}

func TestWriteWorker(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "relay")
	cfg := NewConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := WriteWorker(dir, "orders-edge", cfg); err != nil {
		t.Fatal(err)
	}
	toml, _ := os.ReadFile(filepath.Join(dir, "wrangler.toml"))
	for _, want := range []string{`name = "orders-edge"`, `URL_PATH = "` + cfg.URLPath + `"`, "new_sqlite_classes", `class_name = "RelayStore"`} {
		if !strings.Contains(string(toml), want) {
			t.Errorf("wrangler.toml lacks %q", want)
		}
	}
	if strings.Contains(string(toml), cfg.Key) {
		t.Fatal("the key is in wrangler.toml")
	}
	if pp, err := PollPathOf(dir); err != nil || pp != cfg.PollPath {
		t.Fatalf("poll path %q %v", pp, err)
	}
	key, _ := os.ReadFile(filepath.Join(dir, KeyFile))
	if strings.TrimSpace(string(key)) != cfg.Key {
		t.Fatal("relay.key")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, KeyFile)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("relay.key mode %v", fi.Mode().Perm())
		}
	}
	for _, f := range []string{"worker.js", "core.js"} {
		if b, _ := os.ReadFile(filepath.Join(dir, f)); len(b) == 0 {
			t.Errorf("%s missing", f)
		}
	}
	if WriteWorker(dir, "orders-edge", cfg) == nil {
		t.Fatal("overwrote an existing deploy")
	}
}
