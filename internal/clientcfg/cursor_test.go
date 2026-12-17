package clientcfg

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// docs/M30-agents.md §7.3: installing in Cursor and Codex keeps the user's hooks, a second run
// changes nothing byte for byte (Codex trusts a hook by its hash), and undo leaves the file
// as it was.

const userCursorHooks = `{
  "version": 1,
  "hooks": {
    "afterFileEdit": [
      {
        "command": "./hooks/format.sh"
      }
    ],
    "beforeShellExecution": [
      {
        "command": "./approve-network.sh",
        "matcher": "curl|wget|nc "
      }
    ]
  }
}
`

const userCodexHooks = `{
  "description": "Optional lifecycle hooks for this workspace.",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/usr/bin/python3 ~/.codex/hooks/policy.py",
            "statusMessage": "Checking Bash command"
          }
        ]
      }
    ]
  }
}
`

func TestAgentHookCommand(t *testing.T) {
	if got := AgentHookCommand("/bin/snare", "/s/hook.json", "cursor"); got != `"/bin/snare" hook -config "/s/hook.json" -agent cursor` || !IsSnareHook(got) {
		t.Fatal(got)
	}
	if got := AgentHookCommand("/bin/snare", "/s/hook.json", "claude"); got != HookCommand("/bin/snare", "/s/hook.json") {
		t.Fatal("Claude Code's command changed: existing installs would be rewritten")
	}
}

func cursorEntries(t *testing.T, b []byte) map[string][]map[string]any {
	t.Helper()
	var f struct {
		Version int                         `json:"version"`
		Hooks   map[string][]map[string]any `json:"hooks"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Version != 1 {
		t.Fatalf("version %d, %v\n%s", f.Version, err, b)
	}
	return f.Hooks
}

func TestCursorInstallRoundTrip(t *testing.T) {
	cmd := AgentHookCommand("/home/me/bin/snare", "/home/me/.snare/solo/claude-code-hook.json", "cursor")
	out, changed, err := InstallCursorHooks([]byte(userCursorHooks), cmd)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	hooks := cursorEntries(t, out)
	for _, ev := range cursorEvents {
		n := 0
		for _, e := range hooks[ev] {
			if e["command"] == cmd {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%s: %d Snare entries", ev, n)
		}
	}
	if len(hooks["beforeShellExecution"]) != 2 || hooks["beforeShellExecution"][0]["matcher"] != "curl|wget|nc " ||
		len(hooks["afterFileEdit"]) != 1 {
		t.Fatalf("the user's hooks changed:\n%s", out)
	}
	if !CursorHookInstalled(out, cmd) {
		t.Fatal("not seen as installed")
	}
	again, changed, err := InstallCursorHooks(out, cmd)
	if err != nil || changed || !bytes.Equal(again, out) {
		t.Fatalf("second install changed the file (%v):\n%s", err, again)
	}
	back, n, err := UninstallCursorHooks(out)
	if err != nil || n != len(cursorEvents) || string(back) != userCursorHooks {
		t.Fatalf("undo removed %d (%v):\n%s", n, err, back)
	}
}

func TestCursorInstallOnEmptyFile(t *testing.T) {
	cmd := AgentHookCommand("/bin/snare", "/s/hook.json", "cursor")
	for _, in := range []string{"", "  \n", "{}"} {
		out, changed, err := InstallCursorHooks([]byte(in), cmd)
		if err != nil || !changed || len(cursorEntries(t, out)) != len(cursorEvents) {
			t.Fatalf("%q: %v\n%s", in, err, out)
		}
		back, _, _ := UninstallCursorHooks(out)
		var m map[string]any
		if json.Unmarshal(back, &m) != nil || !reflect.DeepEqual(m, map[string]any{"version": float64(1)}) {
			t.Fatalf("undo left %s", back)
		}
	}
	if _, _, err := InstallCursorHooks([]byte("// a comment\n{}"), cmd); err == nil {
		t.Fatal("a file that isn't plain JSON was edited")
	}
}

// A moved binary updates Snare's entry in place instead of adding a second one.
func TestCursorInstallUpdatesACommand(t *testing.T) {
	old := AgentHookCommand("/old/snare", "/s/hook.json", "cursor")
	cmd := AgentHookCommand("/new/snare", "/s/hook.json", "cursor")
	out, _, _ := InstallCursorHooks([]byte(userCursorHooks), old)
	out, changed, err := InstallCursorHooks(out, cmd)
	if err != nil || !changed || !CursorHookInstalled(out, cmd) || CursorHookInstalled(out, old) {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := len(cursorEntries(t, out)["preToolUse"]); n != 1 {
		t.Fatalf("%d preToolUse entries", n)
	}
}

// Codex's hooks.json has Claude Code's shape, so the same installer serves it.
func TestCodexInstallRoundTrip(t *testing.T) {
	cmd := AgentHookCommand("/home/me/bin/snare", "/home/me/.snare/solo/claude-code-hook.json", "codex")
	out, changed, err := InstallHooks([]byte(userCodexHooks), cmd)
	if err != nil || !changed || !ClaudeHookInstalled(out, cmd) {
		t.Fatal(changed, err)
	}
	ev := settingsEvents(t, out)
	if len(ev["PreToolUse"]) != 2 || ev["PreToolUse"][0].Hooks[0].Command != "/usr/bin/python3 ~/.codex/hooks/policy.py" {
		t.Fatalf("the user's hook changed:\n%s", out)
	}
	if ev["PreToolUse"][1].Matcher != "*" {
		t.Fatalf("matcher %q: Codex reads \"*\" as every tool", ev["PreToolUse"][1].Matcher)
	}
	again, changed, err := InstallHooks(out, cmd)
	if err != nil || changed || !bytes.Equal(again, out) {
		t.Fatalf("second install changed the file: Codex would ask to trust it again\n%s", again)
	}
	back, n, err := UninstallHooks(out)
	if err != nil || n != 2 || string(back) != userCodexHooks {
		t.Fatalf("undo removed %d (%v):\n%s", n, err, back)
	}
}

// docs/M31-copilot.md §5: Snare's own file, the same bytes every run, read back exactly.
func TestCopilotHookFile(t *testing.T) {
	snare, cfg := `C:\Program Files\snare\snare.exe`, `C:\Users\dev\.snare\solo\claude-code-hook.json`
	for _, goos := range []string{"linux", "darwin", "windows"} {
		b := CopilotHookFile(snare, cfg, goos)
		if !bytes.Equal(b, CopilotHookFile(snare, cfg, goos)) {
			t.Fatal("not stable")
		}
		var f struct {
			Version int                                     `json:"version"`
			Hooks   map[string][]map[string]json.RawMessage `json:"hooks"`
		}
		if err := json.Unmarshal(b, &f); err != nil || f.Version != 1 || len(f.Hooks) != 3 {
			t.Fatalf("%s: %v %s", goos, err, b)
		}
		for _, ev := range []string{"PreToolUse", "PostToolUse", "PostToolUseFailure"} {
			e := f.Hooks[ev][0]
			if string(e["type"]) != `"command"` || string(e["timeoutSec"]) != "10" {
				t.Fatalf("%s %s: %s", goos, ev, b)
			}
			_, hasExec := e["exec"]
			_, hasBash := e["bash"]
			if hasExec == hasBash || hasExec != CopilotFailsClosed(goos) {
				t.Fatalf("%s %s: exec %v bash %v", goos, ev, hasExec, hasBash)
			}
		}
		if goos != "windows" && !strings.Contains(string(b), `|| true"`) {
			t.Fatalf("%s: no fail-open wrapper: %s", goos, b)
		}
		s, c, ok := CopilotHookCommand(b)
		if !ok || s != filepath.ToSlash(snare) || c != filepath.ToSlash(cfg) || !IsCopilotHookFile(b) {
			t.Fatalf("%s: read back %q %q %v", goos, s, c, ok)
		}
	}
	for _, other := range []string{``, `{}`, `{"version":1,"hooks":{"PreToolUse":[{"type":"command","bash":"./audit.sh"}]}}`,
		string(bytes.Replace(CopilotHookFile(snare, cfg, "linux"), []byte("-agent copilot"), []byte("-agent codex"), 1))} {
		if IsCopilotHookFile([]byte(other)) {
			t.Fatalf("someone else's file taken for Snare's: %s", other)
		}
	}
}
