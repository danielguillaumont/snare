package solo

import (
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

// docs/M19-solo-mode.md §4: env generation and reuse, service definitions per OS.

func TestEnvRoundTripAndPrivacy(t *testing.T) {
	p := At(t.TempDir())
	e := NewEnv(p, DefaultBasePort, "")
	if e["SNARE_HTTP_ADDR"] != "127.0.0.1:47801" || e["SNARE_ADMIN_ADDR"] != "127.0.0.1:47802" || e["SNARE_DASHBOARD_ADDR"] != "127.0.0.1:47803" {
		t.Fatalf("addresses: %v", e)
	}
	if len(e["SNARE_KEY"]) != 64 || len(e["SNARE_ADMIN_KEY"]) != 48 || len(e["SNARE_SEAL_KEY"]) != 64 {
		t.Fatal("key lengths")
	}
	if !e.LoopbackOnly() || e.AdminURL() != "http://127.0.0.1:47802" {
		t.Fatal("loopback")
	}
	e[KeyViewerKey] = "viewer=key=with=equals"
	if err := e.Write(p.Env); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p.Env); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	got, err := LoadEnv(p.Env)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range e {
		if got[k] != v {
			t.Fatalf("%s: %q != %q", k, got[k], v)
		}
	}
	if f := NewEnv(p, DefaultBasePort, ""); f["SNARE_KEY"] == e["SNARE_KEY"] {
		t.Fatal("keys not fresh")
	}
	pub := NewEnv(p, 50000, "https://snare.example.net")
	if pub.LoopbackOnly() || pub["SNARE_HTTP_ADDR"] != "127.0.0.1:50000" {
		t.Fatalf("public url: %v", pub)
	}
	bad := Env{"X": "a\nSNARE_ADMIN_KEY=evil"}
	if bad.Write(filepath.Join(t.TempDir(), "e")) == nil {
		t.Fatal("newline in a value accepted")
	}
	if os.WriteFile(p.Env, []byte("NOEQUALS\n"), 0o600); true {
		if _, err := LoadEnv(p.Env); err == nil {
			t.Fatal("malformed line accepted")
		}
	}
}

func TestApplyKeepsExistingEnvironment(t *testing.T) {
	t.Setenv("SNARE_SOLO_TEST_A", "from-shell")
	t.Setenv("SNARE_SOLO_TEST_C", "") // empty counts as unset
	if err := (Env{"SNARE_SOLO_TEST_A": "from-file", "SNARE_SOLO_TEST_B": "b", "SNARE_SOLO_TEST_C": "c"}).Apply(); err != nil {
		t.Fatal(err)
	}
	defer os.Unsetenv("SNARE_SOLO_TEST_B")
	if os.Getenv("SNARE_SOLO_TEST_A") != "from-shell" || os.Getenv("SNARE_SOLO_TEST_B") != "b" || os.Getenv("SNARE_SOLO_TEST_C") != "c" {
		t.Fatal("apply")
	}
}

func service(goos string) Service {
	d := "/home/dev/my snare/solo" // Unix paths, whatever OS runs the test
	p := Paths{Dir: d, Env: d + "/solo.env", ServerLog: d + "/server.log"}
	exe := "/opt/snare 100%/snare"
	if goos == "windows" {
		d := `C:\Users\Dev O'Neil\.snare\solo` // Windows paths, whatever OS runs the test
		p = Paths{Dir: d, Env: d + `\solo.env`, ServerLog: d + `\server.log`}
		exe = `C:\Program Files\snare\snare.exe`
	}
	return Service{GOOS: goos, Exe: exe, Paths: p, Home: "/home/dev", User: `LAPTOP\dev`, UID: 501}
}

func TestSystemdUnit(t *testing.T) {
	b, err := service("linux").Definition()
	if err != nil {
		t.Fatal(err)
	}
	want := `ExecStart="/opt/snare 100%%/snare" serve -env "/home/dev/my snare/solo/solo.env"`
	if !strings.Contains(string(b), want+"\n") || !strings.Contains(string(b), "WantedBy=default.target") {
		t.Fatalf("unit:\n%s", b)
	}
	if f := service("linux").File(); filepath.ToSlash(f) != "/home/dev/.config/systemd/user/snare.service" {
		t.Fatal(f)
	}
}

func TestLaunchdPlist(t *testing.T) {
	s := service("darwin")
	s.Exe = "/Users/dev/bin/snare<&>"
	b, err := s.Definition()
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(b, new(struct{})); err != nil {
		t.Fatalf("not XML: %v\n%s", err, b)
	}
	for _, want := range []string{"<string>/Users/dev/bin/snare&lt;&amp;&gt;</string>", "<string>serve</string>", "<string>-env</string>",
		"<string>/home/dev/my snare/solo/solo.env</string>", "<key>RunAtLoad</key><true/>"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("plist lacks %s:\n%s", want, b)
		}
	}
}

func TestWindowsTask(t *testing.T) {
	b, err := service("windows").Definition()
	if err != nil {
		t.Fatal(err)
	}
	if b[0] != 0xFF || b[1] != 0xFE {
		t.Fatal("no UTF-16LE BOM")
	}
	u := make([]uint16, (len(b)-2)/2)
	for i := range u {
		u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
	}
	x := string(utf16.Decode(u))
	var task struct {
		Actions struct {
			Exec struct{ Command, Arguments string }
		}
		Settings struct{ ExecutionTimeLimit string }
		Triggers struct {
			LogonTrigger struct{ UserId string }
		}
	}
	// encoding/xml refuses the UTF-16 declaration once decoded; drop it.
	if err := xml.Unmarshal([]byte(x[strings.Index(x, "<Task"):]), &task); err != nil {
		t.Fatalf("%v\n%s", err, x)
	}
	if task.Actions.Exec.Command != "conhost.exe" ||
		task.Actions.Exec.Arguments != `--headless "C:\Program Files\snare\snare.exe" serve -env "C:\Users\Dev O'Neil\.snare\solo\solo.env"` {
		t.Fatalf("action: %+v", task.Actions.Exec)
	}
	if task.Settings.ExecutionTimeLimit != "PT0S" || task.Triggers.LogonTrigger.UserId != `LAPTOP\dev` {
		t.Fatalf("task: %+v", task)
	}
	if winQuote(`C:\dir\`) != `"C:\dir\\"` {
		t.Fatal("trailing backslash")
	}
}

func TestInstallAndUninstallCommands(t *testing.T) {
	for goos, want := range map[string][]string{
		"linux":   {"systemctl --user daemon-reload", "systemctl --user enable --now snare.service"},
		"darwin":  {"launchctl bootout gui/501/dev.snare.solo", "launchctl bootstrap gui/501 "},
		"windows": {"schtasks /Create /F /TN Snare /XML ", "schtasks /Run /TN Snare"},
	} {
		s := service(goos)
		home := t.TempDir()
		s.Home, s.Paths = home, At(filepath.Join(home, "solo"))
		var ran []string
		s.Run = func(name string, args ...string) error {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil
		}
		if err := s.Install(); err != nil {
			t.Fatal(goos, err)
		}
		if len(ran) != len(want) {
			t.Fatalf("%s: %q", goos, ran)
		}
		for i := range want {
			if !strings.HasPrefix(ran[i], want[i]) {
				t.Fatalf("%s: %q, want prefix %q", goos, ran[i], want[i])
			}
		}
		if _, err := os.Stat(s.File()); err != nil {
			t.Fatalf("%s: definition not written: %v", goos, err)
		}
		ran = nil
		s.Uninstall()
		if _, err := os.Stat(s.File()); !os.IsNotExist(err) || len(ran) == 0 {
			t.Fatalf("%s: uninstall: %q %v", goos, ran, err)
		}
	}
	if _, err := (Service{GOOS: "plan9"}).Definition(); err == nil {
		t.Fatal("plan9 accepted")
	}
}

// Snare's own keys live in server.conf; an install from before 0.12 has solo.env
// (docs/M19-solo-mode.md, Snare's own keys).
func TestEnvFileNameAndLegacyFallback(t *testing.T) {
	d := t.TempDir()
	p := At(d)
	if filepath.Base(p.Env) != "server.conf" || filepath.Base(p.LegacyEnv) != "solo.env" {
		t.Fatalf("paths %q %q", p.Env, p.LegacyEnv)
	}
	if _, _, err := ReadEnv(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty dir: %v", err)
	}
	old := Env{"SNARE_ADMIN_KEY": "old-key"}
	if err := old.Write(p.LegacyEnv); err != nil {
		t.Fatal(err)
	}
	e, from, err := ReadEnv(p)
	if err != nil || from != p.LegacyEnv || e["SNARE_ADMIN_KEY"] != "old-key" {
		t.Fatalf("legacy: %v %q %v", e, from, err)
	}
	if err := (Env{"SNARE_ADMIN_KEY": "new-key"}).Write(p.Env); err != nil {
		t.Fatal(err)
	}
	e, from, err = ReadEnv(p)
	if err != nil || from != p.Env || e["SNARE_ADMIN_KEY"] != "new-key" {
		t.Fatalf("new file wins: %v %q %v", e, from, err)
	}
}

func TestMoveLegacyEnv(t *testing.T) {
	p := At(t.TempDir())
	if moved, err := MoveLegacyEnv(p); moved || err != nil {
		t.Fatalf("nothing to move: %v %v", moved, err)
	}
	if err := (Env{"SNARE_ADMIN_KEY": "k"}).Write(p.LegacyEnv); err != nil {
		t.Fatal(err)
	}
	moved, err := MoveLegacyEnv(p)
	if !moved || err != nil {
		t.Fatalf("move: %v %v", moved, err)
	}
	if _, err := os.Stat(p.LegacyEnv); !os.IsNotExist(err) {
		t.Fatalf("solo.env left behind: %v", err)
	}
	if e, err := LoadEnv(p.Env); err != nil || e["SNARE_ADMIN_KEY"] != "k" {
		t.Fatalf("server.conf: %v %v", e, err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p.Env); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	// Both present: server.conf is kept, solo.env removed.
	if err := (Env{"SNARE_ADMIN_KEY": "stale"}).Write(p.LegacyEnv); err != nil {
		t.Fatal(err)
	}
	if moved, err := MoveLegacyEnv(p); !moved || err != nil {
		t.Fatalf("second move: %v %v", moved, err)
	}
	if e, _ := LoadEnv(p.Env); e["SNARE_ADMIN_KEY"] != "k" {
		t.Fatalf("server.conf overwritten by a stale solo.env: %v", e)
	}
}
