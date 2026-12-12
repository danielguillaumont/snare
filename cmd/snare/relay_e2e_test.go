package main

import (
	"bufio"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/plant"
	"github.com/danielguillaumont/snare/internal/relay"
)

// docs/M25-relay.md §8, end to end with the real binary: snare up, then snare up -relay with the
// key piped in. The honey file is planted again and calls the relay; the honey key used there
// raises a notification saying it came from off this machine; a forged one doesn't; a stopped
// relay fails snare status. CI runs it on Linux, macOS and Windows.
func TestSoloRelayEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	work := t.TempDir()
	exe := filepath.Join(work, "bin", "snare")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	// The relay, as the user would deploy it.
	rdir := filepath.Join(work, "relay-worker")
	if out, err := exec.Command(exe, "relay", "deploy", "-name", "orders-edge", "-dir", rdir).CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "npx wrangler deploy") {
		t.Fatalf("relay deploy: %v\n%s", err, out)
	}
	if out, err := exec.Command(exe, "relay", "deploy", "-name", "snare-relay", "-dir", filepath.Join(work, "x")).CombinedOutput(); err == nil {
		t.Fatalf("a relay named snare-relay was accepted:\n%s", out)
	}
	pollPath, err := relay.PollPathOf(rdir)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(rdir, relay.KeyFile)
	kb, _ := os.ReadFile(keyFile)
	key := strings.TrimSpace(string(kb))
	rcfg := relay.Config{URLPath: "/api/v2/", PollPath: pollPath, Key: key}
	rst, err := relay.OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer rst.Close()
	rsrv, err := relay.NewServer(rcfg, rst, nil)
	if err != nil {
		t.Fatal(err)
	}
	rh := httptest.NewServer(rsrv)
	defer rh.Close()

	home := filepath.Join(work, "home")
	repo := filepath.Join(work, "repo")
	for _, d := range []string{home, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	state := filepath.Join(home, ".snare", "solo")
	env := append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "SNARE_SOLO_HOME="+state,
		"SNARE_NOTIFY=log", "SNARE_RELAY_POLL=200ms", "SNARE_ADMIN_URL=", "SNARE_ADMIN_KEY=", "SNARE_RELAY_KEY=")
	run := func(stdin []byte, args ...string) (string, int) {
		cmd := exec.Command(exe, args...)
		cmd.Dir, cmd.Env = repo, env
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return string(out), code
	}
	t.Cleanup(func() { run(nil, "down", "-purge") })

	if out, code := run(nil, "up", "-no-service", "-hooks=false", "-ports", strconv.Itoa(freeBase(t))); code != 0 {
		t.Fatalf("up: exit %d\n%s", code, out)
	}
	honeyPath := filepath.Join(repo, plant.RepoFile)
	before, _ := os.ReadFile(honeyPath)

	// Without the key, -relay refuses; with a wrong key, too.
	if out, code := run(nil, "up", "-no-service", "-hooks=false", "-relay", rh.URL+pollPath); code == 0 || !strings.Contains(out, "relay key") {
		t.Fatalf("up -relay without a key: exit %d\n%s", code, out)
	}
	if out, code := run([]byte(strings.Repeat("w", 64)+"\n"), "up", "-no-service", "-hooks=false", "-relay", rh.URL+pollPath); code == 0 || !strings.Contains(out, "check the relay URL and key") {
		t.Fatalf("up -relay with a wrong key: exit %d\n%s", code, out)
	}

	out, code := run(kb, "up", "-no-service", "-hooks=false", "-relay", rh.URL+pollPath)
	if code != 0 || !strings.Contains(out, "answers; honey URLs call it") || !strings.Contains(out, "planted again") {
		t.Fatalf("up -relay: exit %d\n%s", code, out)
	}
	after, _ := os.ReadFile(honeyPath)
	if bytes.Equal(before, after) {
		t.Fatal("the honey file was not planted again")
	}
	var baseURL, honeyKey string
	sc := bufio.NewScanner(bytes.NewReader(after))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch {
		case strings.HasSuffix(k, "API_BASE_URL"):
			baseURL = strings.Trim(v, `"`)
		case strings.HasSuffix(k, "API_KEY"):
			honeyKey = strings.Trim(v, `"`)
		}
	}
	if !strings.HasPrefix(baseURL, rh.URL+"/api/v2") || honeyKey == "" {
		t.Fatalf("honey file after -relay:\n%s", after)
	}
	conf, _ := os.ReadFile(filepath.Join(state, "server.conf"))
	if !strings.Contains(string(conf), "SNARE_RELAY_URL="+rh.URL+pollPath) {
		t.Fatalf("server.conf lacks the relay")
	}

	// The thief, elsewhere, uses the key against the honey base URL; and a forgery.
	for _, k := range []string{honeyKey, "snr" + strings.Repeat("c", 32)} {
		req, _ := http.NewRequest("GET", baseURL+"/charges", nil)
		req.Header.Set("Authorization", "Bearer "+k)
		if _, err := http.DefaultClient.Do(req); err != nil {
			t.Fatal(err)
		}
	}
	notes := waitNotifications(t, filepath.Join(state, "notifications.log"), 1)
	if len(notes) != 1 || !strings.Contains(notes[0]["body"].(string), "off this machine") {
		t.Fatalf("notifications: %v", notes)
	}
	time.Sleep(time.Second) // the forgery had its chance to arrive
	if notes := waitNotifications(t, filepath.Join(state, "notifications.log"), 1); len(notes) != 1 {
		t.Fatalf("a forged key notified: %v", notes)
	}

	if out, _ := run(nil, "status"); !strings.Contains(out, "Relay:   127.0.0.1") {
		t.Fatalf("status with the relay up:\n%s", out)
	}
	rh.Close()
	var st string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if st, code = run(nil, "status"); strings.Contains(st, "Relay:   DOWN") {
			break
		}
	}
	if code != 1 || !strings.Contains(st, "Relay:   DOWN at 127.0.0.1") {
		t.Fatalf("status with the relay down: exit %d\n%s", code, st)
	}
}
