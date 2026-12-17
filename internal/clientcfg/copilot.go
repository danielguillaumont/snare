package clientcfg

// GitHub Copilot's hook file (docs/M31-copilot.md §3, §5). Copilot reads every *.json in
// ~/.copilot/hooks/ ($COPILOT_HOME/hooks/), so Snare owns one whole file, snare.json, and never
// edits another (https://docs.github.com/en/copilot/reference/hooks-reference, read
// 2026-12-17).

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
)

// CopilotHookFileName is the file Snare writes in Copilot's user hooks directory.
const CopilotHookFileName = "snare.json"

// copilotEvents are the PascalCase events, which send Claude Code's payload shape.
var copilotEvents = []string{"PreToolUse", "PostToolUse", "PostToolUseFailure"}

// copilotEntry is one command hook. Exactly one of Bash and Exec is set.
type copilotEntry struct {
	Type       string   `json:"type"`
	Bash       string   `json:"bash,omitempty"`
	Exec       string   `json:"exec,omitempty"`
	Args       []string `json:"args,omitempty"`
	TimeoutSec int      `json:"timeoutSec"`
}

type copilotFile struct {
	Version int                       `json:"version"`
	Hooks   map[string][]copilotEntry `json:"hooks"`
}

// CopilotFailsClosed reports whether the entry for goos runs snare directly, so that Copilot
// denies every call if the binary goes missing. On Windows the PowerShell wrapper that would
// avoid it cost a median 233 ms per call, over M31's 100 ms bar (§3, Results).
func CopilotFailsClosed(goos string) bool { return goos == "windows" }

// CopilotHookFile is the whole of snare.json for this binary and config: the same bytes on
// every run. On macOS and Linux a bash wrapper turns a missing binary into no decision
// (|| true; Snare's own answers all exit 0). On Windows the entry execs snare directly.
func CopilotHookFile(snare, cfg, goos string) []byte {
	snare, cfg = filepath.ToSlash(snare), filepath.ToSlash(cfg)
	e := copilotEntry{Type: "command", TimeoutSec: hookTimeout}
	if CopilotFailsClosed(goos) {
		e.Exec, e.Args = snare, []string{"hook", "-config", cfg, "-agent", "copilot"}
	} else {
		e.Bash = AgentHookCommand(snare, cfg, "copilot") + " || true"
	}
	f := copilotFile{Version: 1, Hooks: map[string][]copilotEntry{}}
	for _, ev := range copilotEvents {
		f.Hooks[ev] = []copilotEntry{e}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(f) // map keys are sorted: stable output
	return buf.Bytes()
}

// CopilotHookCommand reads snare.json and returns the snare binary it runs and the config it
// passes, from the PreToolUse entry. ok is false when the file isn't Snare's or lacks an event.
func CopilotHookCommand(b []byte) (snare, cfg string, ok bool) {
	var f copilotFile
	if json.Unmarshal(b, &f) != nil {
		return "", "", false
	}
	for _, ev := range copilotEvents {
		es := f.Hooks[ev]
		if len(es) != 1 {
			return "", "", false
		}
		s, c, good := copilotEntryParts(es[0])
		if !good || (snare != "" && (s != snare || c != cfg)) {
			return "", "", false
		}
		snare, cfg = s, c
	}
	return snare, cfg, true
}

func copilotEntryParts(e copilotEntry) (snare, cfg string, ok bool) {
	if e.Exec != "" {
		a := e.Args
		if len(a) == 5 && a[0] == "hook" && a[1] == "-config" && a[3] == "-agent" && a[4] == "copilot" {
			return e.Exec, a[2], true
		}
		return "", "", false
	}
	cmd := strings.TrimSuffix(e.Bash, " || true")
	if !IsSnareHook(cmd) || !strings.HasSuffix(cmd, " -agent copilot") || !strings.HasPrefix(cmd, `"`) {
		return "", "", false
	}
	end := strings.Index(cmd[1:], `"`)
	i := strings.Index(cmd, ` hook -config "`)
	if end < 0 || i < 0 {
		return "", "", false
	}
	rest := cmd[i+len(` hook -config "`):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return "", "", false
	}
	return cmd[1 : end+1], rest[:j], true
}

// IsCopilotHookFile reports whether b is a snare.json that Snare wrote, so snare down only
// deletes its own file.
func IsCopilotHookFile(b []byte) bool {
	_, _, ok := CopilotHookCommand(b)
	return ok
}
