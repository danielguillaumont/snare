package clientcfg

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

// docs/M18-agent-hooks.md §2.5: settings editing keeps the user's file, is idempotent, and
// undo removes only Snare's entries.

const userSettings = `{
  "model": "opus",
  "permissions": {"allow": ["Bash(npm test)"]},
  "hooks": {
    "PostToolUse": [
      {"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "npx prettier --write"}]}
    ]
  },
  "env": {"FOO": "1"}
}`

func settingsEvents(t *testing.T, b []byte) map[string][]struct {
	Matcher string `json:"matcher"`
	Hooks   []struct {
		Type    string `json:"type"`
		Command string `json:"command"`
		Timeout int    `json:"timeout"`
	} `json:"hooks"`
} {
	t.Helper()
	var s struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
				Timeout int    `json:"timeout"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return s.Hooks
}

func TestInstallHooksKeepsTheUsersSettings(t *testing.T) {
	snare, cfg := "/home/me/bin/snare", "/home/me/.snare/claude-code-hook.json"
	want := `"/home/me/bin/snare" hook -config "/home/me/.snare/claude-code-hook.json"`
	if runtime.GOOS == "windows" { // separators become forward slashes, which every shell takes
		snare, cfg = `C:\Users\me\bin\snare.exe`, `C:\Users\me\.snare\claude-code-hook.json`
		want = `"C:/Users/me/bin/snare.exe" hook -config "C:/Users/me/.snare/claude-code-hook.json"`
	}
	cmd := HookCommand(snare, cfg)
	if cmd != want {
		t.Fatalf("command %s", cmd)
	}
	out, changed, err := InstallHooks([]byte(userSettings), cmd)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(out)
	if strings.Index(s, `"model"`) > strings.Index(s, `"permissions"`) || strings.Index(s, `"hooks"`) > strings.Index(s, `"env"`) {
		t.Fatalf("member order changed:\n%s", s)
	}
	ev := settingsEvents(t, out)
	if len(ev["PostToolUse"]) != 2 || ev["PostToolUse"][0].Hooks[0].Command != "npx prettier --write" {
		t.Fatalf("user's hook not kept first: %+v", ev["PostToolUse"])
	}
	for _, name := range []string{"PreToolUse", "PostToolUse"} {
		g := ev[name][len(ev[name])-1]
		if g.Matcher != "*" || len(g.Hooks) != 1 || g.Hooks[0].Command != cmd || g.Hooks[0].Type != "command" || g.Hooks[0].Timeout != 10 {
			t.Fatalf("%s group: %+v", name, g)
		}
	}

	again, changed, err := InstallHooks(out, cmd)
	if err != nil || changed || string(again) != string(out) {
		t.Fatalf("second install changed the file (changed=%v err=%v)", changed, err)
	}
	// A new config path replaces Snare's command rather than adding a second hook.
	moved := HookCommand("/usr/local/bin/snare", "/home/me/.snare/other.json")
	out2, changed, _ := InstallHooks(out, moved)
	if !changed || strings.Count(string(out2), "hook -config") != 2 || !strings.Contains(string(out2), "other.json") {
		t.Fatalf("moved config:\n%s", out2)
	}
}

func TestInstallHooksOnEmptyOrMissingSettings(t *testing.T) {
	cmd := HookCommand("/bin/snare", "/h/.snare/hook.json")
	for _, in := range []string{"", "  ", "{}"} {
		out, changed, err := InstallHooks([]byte(in), cmd)
		if err != nil || !changed || len(settingsEvents(t, out)["PreToolUse"]) != 1 {
			t.Fatalf("%q: changed=%v err=%v\n%s", in, changed, err, out)
		}
	}
	if _, _, err := InstallHooks([]byte(`{"hooks": "nope"}`), cmd); err == nil {
		t.Fatal("hooks that isn't an object accepted")
	}
	if _, _, err := InstallHooks([]byte(`{// comment
}`), cmd); err == nil {
		t.Fatal("non-JSON settings accepted")
	}
}

func TestUninstallHooksRemovesOnlySnare(t *testing.T) {
	cmd := HookCommand("/bin/snare", "/h/.snare/hook.json")
	out, _, _ := InstallHooks([]byte(userSettings), cmd)
	back, n, err := UninstallHooks(out)
	if err != nil || n != 2 {
		t.Fatalf("removed %d, err %v", n, err)
	}
	ev := settingsEvents(t, back)
	if _, ok := ev["PreToolUse"]; ok {
		t.Fatalf("empty PreToolUse left behind:\n%s", back)
	}
	if len(ev["PostToolUse"]) != 1 || ev["PostToolUse"][0].Hooks[0].Command != "npx prettier --write" {
		t.Fatalf("user's hook lost:\n%s", back)
	}
	if _, n, _ := UninstallHooks(back); n != 0 {
		t.Fatal("second undo removed something")
	}
	// Only "hooks" was Snare's: the key goes away entirely.
	solo, _, _ := InstallHooks([]byte(`{"model":"opus"}`), cmd)
	clean, _, _ := UninstallHooks(solo)
	if strings.Contains(string(clean), "hooks") {
		t.Fatalf("hooks key left:\n%s", clean)
	}
}

func TestIsSnareHook(t *testing.T) {
	for cmd, want := range map[string]bool{
		HookCommand(`C:\bin\snare.exe`, `C:\x\hook.json`): true,
		"/usr/bin/snare hook -config /x/hook.json":        true,
		"snare hook -config hook.json":                    true,
		"npx prettier --write":                            false,
		"/usr/bin/snare gateway -config gw.json":          false,
		"/usr/bin/not-snare hook -config x":               false,
	} {
		if got := IsSnareHook(cmd); got != want {
			t.Errorf("IsSnareHook(%q) = %v", cmd, got)
		}
	}
}
