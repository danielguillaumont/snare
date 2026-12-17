package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// docs/M31-copilot.md §7.3 and §7.5, with the real binary: every way out of
// snare hook -agent copilot exits 0, and what the fail-open wrapper costs per call.
func TestCopilotHookCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	work := t.TempDir()
	exe := filepath.Join(work, "snare")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	broken := filepath.Join(work, "broken.json")
	if err := os.WriteFile(broken, []byte(`{"callback_url":`), 0o600); err != nil {
		t.Fatal(err)
	}
	ev := []byte(`{"hook_event_name":"PreToolUse","session_id":"s","timestamp":"2026-12-17T14:00:00Z","cwd":".","tool_name":"Bash","tool_input":{"command":"npm test"}}`)
	run := func(name string, stdin []byte, args ...string) (string, int) {
		cmd := exec.Command(name, args...)
		cmd.Stdin = bytes.NewReader(stdin)
		cmd.Env = append(os.Environ(), "SNARE_HOOK_SELFCHECK=1")
		out, err := cmd.Output()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out)), code
	}

	// §7.3: a usage error, a missing config and a broken one all answer {} with exit 0.
	for _, args := range [][]string{
		{"hook", "-agent", "copilot"},
		{"hook", "-agent", "copilot", "-config", filepath.Join(work, "missing.json")},
		{"hook", "-agent", "copilot", "-config", broken},
		{"hook", "-agent", "copilot", "-config", broken, "-no-such-flag"},
	} {
		if o, c := run(exe, ev, args...); c != 0 || o != "{}" {
			t.Fatalf("%v: exit %d %q", args, c, o)
		}
	}

	// §7.5: the wrapper's cost over 20 runs, against running snare directly, and its answer
	// when the binary is gone. The config is missing on purpose: the hook answers {} at once,
	// so the numbers are the cost of starting processes, which is what the wrapper adds.
	direct := []string{"hook", "-agent", "copilot", "-config", broken}
	var shell string
	var wrap func(bin string) []string
	switch runtime.GOOS {
	case "windows":
		shell = "powershell.exe"
		wrap = func(bin string) []string {
			return []string{"-NoProfile", "-NonInteractive", "-Command", "& '" + bin + "' hook -agent copilot -config '" + broken + "'; exit 0"}
		}
	default:
		shell = "bash"
		wrap = func(bin string) []string {
			return []string{"-c", `"` + bin + `" hook -agent copilot -config "` + broken + `" || true`}
		}
	}
	if _, err := exec.LookPath(shell); err != nil {
		t.Skipf("%s not installed", shell)
	}
	median := func(name string, args ...string) time.Duration {
		run(name, ev, args...) // warm the file cache
		var d []time.Duration
		for i := 0; i < 20; i++ {
			start := time.Now()
			if _, c := run(name, ev, args...); c != 0 {
				t.Fatalf("%s: exit %d", name, c)
			}
			d = append(d, time.Since(start))
		}
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		return (d[9] + d[10]) / 2
	}
	dm, wm := median(exe, direct...), median(shell, wrap(exe)...)
	t.Logf("%s/%s: direct exec median %v; %s wrapper median %v; the wrapper adds %v (bar: 100ms, docs/M31-copilot.md §3)",
		runtime.GOOS, runtime.GOARCH, dm.Round(100*time.Microsecond), shell, wm.Round(100*time.Microsecond), (wm - dm).Round(100*time.Microsecond))
	if o, c := run(shell, ev, wrap(filepath.Join(work, "moved", "snare"))...); c != 0 || o != "" {
		t.Fatalf("%s wrapper, binary missing: exit %d %q", shell, c, o)
	}
}
