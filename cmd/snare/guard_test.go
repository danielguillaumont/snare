package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
	"github.com/danielguillaumont/snare/internal/guard"
)

const (
	fakeRepoKey = "fakeRepoKey-Lq7Wz2Xc9Vn4Bm8Kd3Jf6Hg"
	fakeAWS     = "fake/AwsSecret+Tz5Qy8Pw2Rx7Mv4Nk9Lb=="
)

// docs/M28-guard.md exit criterion 1: no value in scan output, the hook config, or status.
func TestGuardCommandsNeverShowAValue(t *testing.T) {
	home, repo := t.TempDir(), filepath.Join(t.TempDir(), "shop")
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	os.MkdirAll(repo, 0o700)
	os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\naws_secret_access_key = "+fakeAWS+"\n"), 0o600)
	os.WriteFile(filepath.Join(repo, ".env"), []byte("STRIPE_KEY="+fakeRepoKey+"\nADMIN_PASSWORD=Password123!\n"), 0o600)
	src := guard.Sources{Home: home, Dirs: []string{repo}}

	var out bytes.Buffer
	if err := guardScan(src, &out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"2 secret(s) would be guarded", "shop/.env: STRIPE_KEY", "~/.aws/credentials [default] aws_secret_access_key", "shop/.env: ADMIN_PASSWORD (shorter than 16"} {
		if !strings.Contains(s, want) {
			t.Errorf("scan output lacks %q:\n%s", want, s)
		}
	}

	cfgPath := filepath.Join(t.TempDir(), "claude-code-hook.json")
	b, _ := json.Marshal(gateway.HookConfig{CallbackURL: "http://127.0.0.1:1"})
	os.WriteFile(cfgPath, b, 0o600)
	out.Reset()
	if n, err := armGuard(cfgPath, src, gateway.GuardAsk, &out); err != nil || n != 2 {
		t.Fatalf("arm: %d %v", n, err)
	}
	guardStatus(cfgPath, time.Now(), &out)
	raw, _ := os.ReadFile(cfgPath)
	for _, text := range []string{out.String(), s, string(raw)} {
		for _, v := range []string{fakeRepoKey, fakeAWS, "Password123!"} {
			if strings.Contains(text, v) {
				t.Fatalf("a value was shown or stored: %q in\n%s", v, text)
			}
		}
	}
	if !strings.Contains(out.String(), "Guard: 2 secret(s), mode ask") {
		t.Fatalf("status:\n%s", out.String())
	}
	if fi, _ := os.Stat(cfgPath); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("hook config mode %v", fi.Mode())
	}
}
