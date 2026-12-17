package main

// The agents snare up installs its hook in (docs/M30-agents.md §5-6, docs/M31-copilot.md §5):
// Claude Code, Cursor, Codex and GitHub Copilot, each where it is found, at user level only.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/clientcfg"
	"github.com/danielguillaumont/snare/internal/gateway"
)

// agentTarget is one agent and the user-level file its hooks live in.
type agentTarget struct {
	Agent string // one of gateway.Agents
	File  string
}

func (t agentTarget) name() string { return gateway.AgentName(t.Agent) }

// agentTargets are the agents found, in gateway.Agents order.
func (o soloOptions) agentTargets() []agentTarget {
	var out []agentTarget
	for _, a := range gateway.Agents {
		if f := o.agentFile(a); f != "" {
			out = append(out, agentTarget{a, f})
		}
	}
	return out
}

func (o soloOptions) agentFile(agent string) string {
	switch agent {
	case gateway.AgentCursor:
		return o.CursorHooks
	case gateway.AgentCodex:
		return o.CodexHooks
	case gateway.AgentCopilot:
		return o.CopilotHooks
	}
	return o.ClaudeSettings
}

// findAgents fills in the hook file of each agent named in want whose user directory exists,
// unless a file was given with a flag. Codex's directory is $CODEX_HOME when set.
func (o *soloOptions) findAgents(want []string) {
	wanted := map[string]bool{}
	for _, a := range want {
		wanted[strings.TrimSpace(a)] = true
	}
	isDir := func(d string) bool {
		fi, err := os.Stat(d)
		return err == nil && fi.IsDir()
	}
	if !wanted[gateway.AgentClaude] {
		o.ClaudeSettings = ""
	} else if o.ClaudeSettings == "" && o.Home != "" && isDir(filepath.Join(o.Home, ".claude")) {
		o.ClaudeSettings = filepath.Join(o.Home, ".claude", "settings.json")
	}
	if !wanted[gateway.AgentCursor] {
		o.CursorHooks = ""
	} else if o.CursorHooks == "" && o.Home != "" && isDir(filepath.Join(o.Home, ".cursor")) {
		o.CursorHooks = filepath.Join(o.Home, ".cursor", "hooks.json")
	}
	if !wanted[gateway.AgentCodex] {
		o.CodexHooks = ""
	} else if o.CodexHooks == "" {
		dir := os.Getenv("CODEX_HOME")
		if dir == "" && o.Home != "" {
			dir = filepath.Join(o.Home, ".codex")
		}
		if dir != "" && isDir(dir) {
			o.CodexHooks = filepath.Join(dir, "hooks.json")
		}
	}
	if !wanted[gateway.AgentCopilot] {
		o.CopilotHooks = ""
	} else if o.CopilotHooks == "" {
		if dir := copilotDir(o.Home); dir != "" && isDir(dir) {
			o.CopilotHooks = filepath.Join(dir, "hooks", clientcfg.CopilotHookFileName)
		}
	}
}

// copilotDir is Copilot's user directory: $COPILOT_HOME when set, else ~/.copilot.
func copilotDir(home string) string {
	if d := os.Getenv("COPILOT_HOME"); d != "" {
		return d
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".copilot")
}

// installAgentHook adds Snare's entries to the agent's hook file, with a backup.
func installAgentHook(t agentTarget, snare, config string, out io.Writer) error {
	if t.Agent == gateway.AgentClaude {
		return installHook(t.File, snare, config, out)
	}
	if t.Agent == gateway.AgentCopilot {
		return installCopilotHook(t.File, snare, config, out)
	}
	orig, err := os.ReadFile(t.File)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cmd := clientcfg.AgentHookCommand(snare, config, t.Agent)
	var b []byte
	var changed bool
	if t.Agent == gateway.AgentCursor {
		b, changed, err = clientcfg.InstallCursorHooks(orig, cmd)
	} else {
		b, changed, err = clientcfg.InstallHooks(orig, cmd) // Codex's hooks.json has Claude Code's shape
	}
	if err != nil {
		return fmt.Errorf("%s: %w", t.File, err)
	}
	if !changed {
		fmt.Fprintf(out, "%s: Snare hook already installed\n", t.File)
		return nil
	}
	if err := writeSettings(t.File, orig, b, out); err != nil {
		return err
	}
	if t.Agent == gateway.AgentCodex {
		fmt.Fprintln(out, "Codex skips a new or changed hook until you trust it: open /hooks in Codex once and trust Snare's.")
	} else {
		fmt.Fprintln(out, "Cursor loads hooks when it starts: restart it if it is open.")
	}
	return nil
}

// installCopilotHook writes Snare's own file in Copilot's hooks directory, the same bytes
// every run (docs/M31-copilot.md §5).
func installCopilotHook(file, snare, config string, out io.Writer) error {
	want := clientcfg.CopilotHookFile(snare, config, runtime.GOOS)
	orig, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if bytes.Equal(orig, want) {
		fmt.Fprintf(out, "%s: Snare hook already installed\n", file)
		return nil
	}
	if err := writeSettings(file, orig, want, out); err != nil {
		return err
	}
	fmt.Fprintln(out, "Copilot loads hooks when a session starts: start a new session to use it.")
	if clientcfg.CopilotFailsClosed(runtime.GOOS) {
		fmt.Fprintln(out, "Copilot denies tool calls while its hook can't start: if you move or delete snare, run snare up or snare down.")
	}
	return nil
}

// uninstallAgentHook removes Snare's entries from the agent's hook file.
func uninstallAgentHook(t agentTarget, out io.Writer) (int, error) {
	if t.Agent == gateway.AgentClaude {
		return uninstallHook(t.File, out)
	}
	if t.Agent == gateway.AgentCopilot {
		b, err := os.ReadFile(t.File)
		if errors.Is(err, os.ErrNotExist) || (err == nil && !clientcfg.IsCopilotHookFile(b)) {
			return 0, nil // not there, or not Snare's: leave it
		}
		if err != nil {
			return 0, err
		}
		if err := os.Remove(t.File); err != nil {
			return 0, err
		}
		fmt.Fprintf(out, "removed %s\n", t.File)
		return 1, nil
	}
	orig, err := os.ReadFile(t.File)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var b []byte
	var n int
	if t.Agent == gateway.AgentCursor {
		b, n, err = clientcfg.UninstallCursorHooks(orig)
	} else {
		b, n, err = clientcfg.UninstallHooks(orig)
	}
	if err != nil || n == 0 {
		return 0, err
	}
	return n, writeSettings(t.File, orig, b, out)
}

// agentHookCommand returns the command of Snare's hook in the agent's file for this config,
// and whether it is installed for every event Snare registers there.
func agentHookCommand(t agentTarget, config string) (string, bool) {
	b, err := os.ReadFile(t.File)
	if err != nil {
		return "", false
	}
	if t.Agent == gateway.AgentCopilot {
		snare, cfg, ok := clientcfg.CopilotHookCommand(b)
		if !ok || cfg != filepath.ToSlash(config) {
			return "", false
		}
		return `"` + snare + `"`, true
	}
	for _, c := range clientcfg.SnareHookCommands(b) {
		if !strings.Contains(c, filepath.ToSlash(config)) || agentOf(c) != t.Agent {
			continue
		}
		if t.Agent == gateway.AgentCursor {
			return c, clientcfg.CursorHookInstalled(b, c)
		}
		return c, clientcfg.ClaudeHookInstalled(b, c)
	}
	return "", false
}

// agentOf is the -agent a hook command passes, Claude Code when it passes none.
func agentOf(cmd string) string {
	if i := strings.LastIndex(cmd, " -agent "); i >= 0 {
		return strings.TrimSpace(cmd[i+len(" -agent "):])
	}
	return gateway.AgentClaude
}

// selfCheckEnv tells snare hook that the run is snare up's own check, so it doesn't count as
// the agent having run the hook (§6).
const selfCheckEnv = "SNARE_HOOK_SELFCHECK"

// selfCheck runs the hook exactly as the agent will, on a harmless event in the agent's
// format, and checks the answer lets it through. It proves the binary, the quoting, the
// config and the adapter; whether the agent calls the hook shows in "last ran".
func selfCheck(ctx context.Context, t agentTarget, snare, config string) error {
	var ev []byte
	switch t.Agent {
	case gateway.AgentCursor:
		ev, _ = json.Marshal(map[string]any{"conversation_id": "snare-self-check", "hook_event_name": "beforeShellExecution",
			"command": "echo snare self-check", "cwd": ".", "sandbox": false})
	default:
		ev, _ = json.Marshal(map[string]any{"session_id": "snare-self-check", "hook_event_name": "PreToolUse", "cwd": ".",
			"permission_mode": "default", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo snare self-check"}})
	}
	if t.Agent == gateway.AgentCopilot {
		ev, _ = json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "snare-self-check", "timestamp": time.Now().UTC().Format(time.RFC3339),
			"cwd": ".", "tool_name": "Bash", "tool_input": map[string]any{"command": "echo snare self-check"}})
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := []string{"hook", "-config", config}
	if t.Agent != gateway.AgentClaude {
		args = append(args, "-agent", t.Agent)
	}
	cmd := exec.CommandContext(ctx, snare, args...)
	if t.Agent == gateway.AgentCopilot && !clientcfg.CopilotFailsClosed(runtime.GOOS) {
		// Run the entry as Copilot does: through bash, with the fail-open wrapper.
		cmd = exec.CommandContext(ctx, "bash", "-c", clientcfg.AgentHookCommand(snare, config, t.Agent)+" || true")
	}
	cmd.Stdin = bytes.NewReader(ev)
	cmd.Env = append(os.Environ(), selfCheckEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the hook failed: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	got := strings.TrimSpace(stdout.String())
	switch t.Agent {
	case gateway.AgentCursor:
		var a struct {
			Permission string `json:"permission"`
		}
		if json.Unmarshal([]byte(got), &a) != nil || a.Permission != "allow" {
			return fmt.Errorf("the hook answered %q to a harmless command, want allow", got)
		}
	case gateway.AgentCopilot:
		if got != "{}" {
			return fmt.Errorf("the hook answered %q to a harmless command, want {}", got)
		}
	default:
		if got != "" {
			return fmt.Errorf("the hook answered %q to a harmless command, want nothing", got)
		}
	}
	return nil
}

// guardLine says what guard's mode means in each agent (§4).
func guardLine(agent, mode string) string {
	if mode != gateway.GuardAsk {
		return mode
	}
	switch agent {
	case gateway.AgentCodex:
		return "ask → deny (Codex hooks can't ask)"
	case gateway.AgentCursor:
		return "ask on shell and MCP calls, deny on other tools (Cursor can't ask there)"
	}
	return "ask"
}

// agentStatus prints one line per agent for snare status and reports whether all found
// agents are armed.
func agentStatus(o soloOptions, config string, now time.Time, out io.Writer) bool {
	ok := true
	guardMode := ""
	if c, err := gateway.LoadHookConfig(config); err == nil && c.Guard != nil {
		guardMode = c.Guard.Mode
	}
	state := config + ".state"
	if c, err := gateway.LoadHookConfig(config); err == nil {
		state = c.StateFile
	}
	for _, a := range gateway.Agents {
		file := o.agentFile(a)
		t := agentTarget{a, file}
		if file == "" {
			fmt.Fprintf(out, "  %s: not found\n", t.name())
			continue
		}
		cmd, installed := agentHookCommand(t, config)
		if !installed {
			fmt.Fprintf(out, "  %s: NO Snare hook in %s; run snare up\n", t.name(), file)
			ok = false
			continue
		}
		line := fmt.Sprintf("  %s: hook installed (%s)", t.name(), file)
		if exe := hookExe(cmd); exe != "" {
			if _, err := os.Stat(exe); err != nil {
				line += fmt.Sprintf("; it runs %s, which is missing: run snare up from where snare is now", exe)
				ok = false
			}
		}
		if last := gateway.LastRan(state, a); last.IsZero() {
			if a == gateway.AgentCodex {
				line += "; hasn't run yet (in Codex, open /hooks and trust Snare's hook)"
			} else {
				line += "; hasn't run yet"
			}
		} else {
			line += "; last ran " + now.Sub(last).Round(time.Minute).String() + " ago"
		}
		if guardMode != "" && a != gateway.AgentClaude {
			line += "; guard " + guardLine(a, guardMode)
		}
		if a == gateway.AgentCopilot && clientcfg.CopilotFailsClosed(runtime.GOOS) {
			line += "; Copilot denies tool calls if this binary goes missing (snare down removes the hook)"
		}
		fmt.Fprintln(out, line)
	}
	return ok
}

// hookExe is the executable a hook command runs.
func hookExe(cmd string) string {
	if strings.HasPrefix(cmd, `"`) {
		if end := strings.Index(cmd[1:], `"`); end >= 0 {
			return filepath.FromSlash(cmd[1 : end+1])
		}
	}
	return ""
}
