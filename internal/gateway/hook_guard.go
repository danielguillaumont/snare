package gateway

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/guard"
)

// Guard modes (docs/M28-guard.md §5).
const (
	GuardAsk  = "ask"  // the agent asks the user to allow the call; deny where it can't ask
	GuardDeny = "deny" // the call is blocked and Claude is told why
	GuardWarn = "warn" // the call goes ahead; the match is logged
)

// Guard is the part of a hook config that recognizes the user's own secrets. It holds a salt
// and truncated HMACs, never a value.
type Guard struct {
	Mode    string        `json:"mode"`
	Salt    string        `json:"salt"`
	Entries []guard.Entry `json:"entries"`
	ReadAt  time.Time     `json:"read_at"`
}

func (g *Guard) validate() error {
	switch g.Mode {
	case GuardAsk, GuardDeny, GuardWarn:
	default:
		return fmt.Errorf("guard.mode %q: want ask, deny or warn", g.Mode)
	}
	if len(g.Entries) > 0 && len(g.Salt) < 16 {
		return fmt.Errorf("guard entries need a salt of at least 16 characters")
	}
	return nil
}

// GuardMatch is one tool call that carried a guarded secret: names only.
type GuardMatch struct {
	At       time.Time `json:"at"`
	Tool     string    `json:"tool"`
	Names    []string  `json:"names"`
	Decision string    `json:"decision"`
}

func guardLog(stateFile string) string { return stateFile + ".guard" }

// guardCheck returns a verdict for a tool call carrying one of the user's secrets, or nil.
// Matches stay on the machine: they are logged next to the hook state and never sent to
// Snare's server (docs/M28-guard.md §5).
func (h *Hook) guardCheck(p hookPayload, strs []string) *Verdict {
	g := h.Cfg.Guard
	if g == nil || len(g.Entries) == 0 {
		return nil
	}
	names := guard.NewSet(g.Salt, g.Entries).Find(strs...)
	if len(names) == 0 {
		return nil
	}
	tool := contextSafe(p.ToolName)
	which := strings.Join(names, ", ")
	return h.guardDecide(p, names,
		fmt.Sprintf("Snare: this %s call contains your secret %s. Allow it to run?", tool, which),
		fmt.Sprintf("Snare blocked this %s call: it contains the secret %s from this machine. "+
			"Secrets can't be sent in tool calls here; use an environment variable reference instead of the value.", tool, which))
}

// guardDecide applies guard's mode to a match, logs it, and returns the verdict: ask, deny,
// or nil for warn. Where the agent can't ask, ask becomes deny and the reason says why.
func (h *Hook) guardDecide(p hookPayload, names []string, askText, denyText string) *Verdict {
	g := h.Cfg.Guard
	tool := contextSafe(p.ToolName)
	decision := g.Mode
	// Where the agent can't ask (Codex; Cursor outside shell and MCP calls; Claude Code in
	// permission-bypass mode, where nobody is watching), ask becomes deny: letting the call
	// through would be worse than no guard (docs/M30-agents.md §4).
	why := ""
	if decision == GuardAsk && !p.CanAsk {
		decision = GuardDeny
		switch {
		case h.Agent == AgentCodex:
			why = " Codex hooks can't ask, so guard's ask mode blocks instead; snare guard refresh -mode warn lets such calls run."
		case h.Agent == AgentCursor:
			why = fmt.Sprintf(" Cursor can't ask before a %s call, so guard's ask mode blocks it.", tool)
		}
	}
	recordJSONLine(guardLog(h.Cfg.StateFile), GuardMatch{At: h.now().UTC(), Tool: tool, Names: names, Decision: decision}, skipLogMax)
	switch decision {
	case GuardAsk:
		return &Verdict{Decision: GuardAsk, Reason: askText}
	case GuardDeny:
		return &Verdict{Decision: GuardDeny, Reason: denyText + why}
	}
	return nil // warn: logged only
}

// ReadGuardMatches counts guard matches since a time and returns the latest.
func ReadGuardMatches(stateFile string, since time.Time) (n int, last GuardMatch, err error) {
	for _, p := range []string{guardLog(stateFile) + ".1", guardLog(stateFile)} {
		f, e := os.Open(p)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return n, last, e
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var m GuardMatch
			if json.Unmarshal(sc.Bytes(), &m) != nil || m.At.Before(since) {
				continue
			}
			n++
			if !m.At.Before(last.At) {
				last = m
			}
		}
		f.Close()
	}
	return n, last, nil
}

// recordJSONLine appends v to a log that starts again from one older copy past max bytes.
func recordJSONLine(path string, v any, max int64) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > max {
		_ = os.Rename(path, path+".1")
	}
	line, _ := json.Marshal(v)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}

// Output is what snare hook prints on stdout for a verdict with a Decision (Claude Code's
// PreToolUse JSON, https://code.claude.com/docs/en/hooks).
func (v Verdict) Output() []byte {
	if v.Decision == "" {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"hookSpecificOutput": map[string]string{
		"hookEventName": "PreToolUse", "permissionDecision": v.Decision, "permissionDecisionReason": v.Reason}})
	return b
}
