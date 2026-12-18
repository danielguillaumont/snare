package gateway

// One hook core, an adapter per agent (docs/M30-agents.md §3). An adapter reads the agent's
// event into hookPayload and writes the core's Verdict back in the agent's answer format.
// Everything between those two steps is agent-neutral.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Agents with a hook adapter.
const (
	AgentClaude  = "claude"  // Claude Code (docs/M18-agent-hooks.md)
	AgentCursor  = "cursor"  // Cursor (docs/M30-agents.md §2)
	AgentCodex   = "codex"   // Codex CLI (docs/M30-agents.md §2)
	AgentCopilot = "copilot" // GitHub Copilot: the CLI, VS Code and the app (docs/M31-copilot.md)
)

// Agents lists the agents in the order snare up and snare status show them.
var Agents = []string{AgentClaude, AgentCursor, AgentCodex, AgentCopilot}

// AgentName is an agent's display name.
func AgentName(agent string) string {
	switch agent {
	case AgentCursor:
		return "Cursor"
	case AgentCodex:
		return "Codex"
	case AgentCopilot:
		return "Copilot"
	}
	return "Claude Code"
}

// ValidAgent reports whether agent has an adapter. The empty string is Claude Code.
func ValidAgent(agent string) bool {
	switch agent {
	case "", AgentClaude, AgentCursor, AgentCodex, AgentCopilot:
		return true
	}
	return false
}

// sessionPrefix keeps each agent's sessions apart in incidents and alerts.
func sessionPrefix(agent string) string {
	switch agent {
	case AgentCursor:
		return "cu-"
	case AgentCodex:
		return "cx-"
	case AgentCopilot:
		return "cp-"
	}
	return "cc-"
}

// IsHookSession reports whether a session id came from an agent hook, of any agent.
func IsHookSession(s string) bool {
	for _, p := range []string{"cc-", "cu-", "cx-", "cp-"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// Event phases, after the adapter has read the agent's event name.
const (
	phasePre  = "pre"
	phasePost = "post"
)

// Answer is what one snare hook run prints and returns.
type Answer struct {
	Code   int
	Stdout []byte
	Stderr string
}

// AllowAnswer is the answer when the hook can't run its checks at all (an unreadable
// config): the call goes ahead. Cursor blocks on a missing or malformed answer from a
// permission hook, so it gets an explicit allow (§3). Copilot gets {}: no decision, so its
// own permission flow decides (docs/M31-copilot.md §3).
func AllowAnswer(agent string) Answer {
	switch agent {
	case AgentCursor:
		return Answer{Stdout: cursorAllow}
	case AgentCopilot:
		return Answer{Stdout: noDecision}
	}
	return Answer{}
}

var (
	cursorAllow = []byte(`{"permission":"allow"}`)
	noDecision  = []byte(`{}`)
)

// Run reads one event (at most MaxPayload bytes), checks it and returns the agent's answer.
// It never panics and never returns a malformed answer (docs/M30-agents.md §7.4).
func (h *Hook) Run(ctx context.Context, r io.Reader) (a Answer) {
	defer func() {
		if rec := recover(); rec != nil {
			RecordSkip(h.Cfg.StateFile, fmt.Sprintf("answer failed: %v", rec))
			a = AllowAnswer(h.Agent)
		}
	}()
	v, p := h.handleInput(ctx, r)
	return h.answer(v, p)
}

// answer writes a verdict in the agent's format. p.Phase is empty when the event couldn't
// be read.
func (h *Hook) answer(v Verdict, p hookPayload) Answer {
	switch h.Agent {
	case AgentCursor:
		if p.Phase == phasePost {
			return Answer{Stdout: []byte(`{}`)}
		}
		switch {
		case v.Block:
			return Answer{Stdout: cursorJSON("deny", v.Reason)}
		case v.Decision == GuardDeny:
			return Answer{Stdout: cursorJSON("deny", v.Reason)}
		case v.Decision == GuardAsk:
			return Answer{Stdout: cursorJSON("ask", v.Reason)}
		}
		return Answer{Stdout: cursorAllow}
	case AgentCopilot:
		// Copilot denies a call when a hook exits non-zero and hides the reason, so the verdict
		// is always JSON with exit 0, a block included (docs/M31-copilot.md §3).
		switch {
		case p.Phase == phasePost:
		case v.Block, v.Decision == GuardDeny:
			return Answer{Stdout: copilotJSON("deny", v.Reason)}
		case v.Decision == GuardAsk:
			return Answer{Stdout: copilotJSON("ask", v.Reason)}
		}
		return Answer{Stdout: noDecision}
	default: // Claude Code and Codex share the answer format
		if v.Block {
			return Answer{Code: 2, Stderr: v.Reason}
		}
		if h.Agent == AgentCodex && v.Decision == GuardAsk {
			// Codex fails the hook on "ask" and runs the call; guardCheck never asks
			// there, and this keeps it that way if that ever changes.
			v.Decision = GuardDeny
		}
		return Answer{Stdout: v.Output()}
	}
}

func copilotJSON(decision, reason string) []byte {
	b, _ := json.Marshal(map[string]string{"permissionDecision": decision, "permissionDecisionReason": reason})
	return b
}

func cursorJSON(permission, reason string) []byte {
	b, _ := json.Marshal(map[string]string{"permission": permission, "user_message": reason, "agent_message": reason})
	return b
}

// read turns an agent's event into the core's payload. ok is false for an event that
// isn't JSON.
func (h *Hook) read(payload []byte) (hookPayload, bool) {
	switch h.Agent {
	case AgentCursor:
		return readCursor(payload)
	case AgentCopilot:
		return readCopilot(payload)
	default:
		var p hookPayload
		if err := json.Unmarshal(payload, &p); err != nil {
			return p, false
		}
		switch p.Event {
		case "PreToolUse":
			p.Phase = phasePre
		case "PostToolUse":
			p.Phase = phasePost
		}
		// Claude Code asks; whether it does in permission-bypass mode is undocumented, and
		// nobody is watching then. Codex hooks can't ask at all (§4).
		p.CanAsk = h.Agent != AgentCodex && p.PermissionMode != "bypassPermissions"
		return p, true
	}
}

// cursorEvent is the part of a Cursor hook event the checks use
// (https://cursor.com/docs/agent/hooks, read 2026-12-17).
type cursorEvent struct {
	Event          string          `json:"hook_event_name"`
	ConversationID string          `json:"conversation_id"`
	ToolName       string          `json:"tool_name"`
	Input          json.RawMessage `json:"tool_input"`
	Output         json.RawMessage `json:"tool_output"`
	Command        string          `json:"command"`
	Cwd            string          `json:"cwd"`
	Roots          []string        `json:"workspace_roots"`
}

func readCursor(payload []byte) (hookPayload, bool) {
	var e cursorEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return hookPayload{}, false
	}
	p := hookPayload{SessionID: e.ConversationID, Event: e.Event, Cwd: e.Cwd}
	if p.Cwd == "" && len(e.Roots) > 0 {
		p.Cwd = e.Roots[0]
	}
	switch e.Event {
	case "beforeShellExecution":
		p.Phase, p.CanAsk, p.ToolName = phasePre, true, "Shell"
		p.Input, _ = json.Marshal(map[string]string{"command": e.Command})
	case "beforeMCPExecution":
		p.Phase, p.CanAsk, p.ToolName = phasePre, true, "MCP:"+e.ToolName
		p.Input = decodedJSON(e.Input)
	case "preToolUse":
		p.Phase, p.ToolName, p.Input = phasePre, e.ToolName, decodedJSON(e.Input)
		// Shell and MCP calls are checked by their own events, which can ask; checking them
		// here as well would send a honey hit twice (§3).
		p.Covered = e.ToolName == "Shell" || strings.HasPrefix(e.ToolName, "MCP:")
	case "postToolUse":
		p.Phase, p.ToolName = phasePost, e.ToolName
		p.Input, p.Response = decodedJSON(e.Input), decodedJSON(e.Output)
	}
	return p, true
}

// copilotEvent is the part of a Copilot hook event the checks use: the "VS Code compatible"
// payload that PascalCase event names select (docs/M31-copilot.md §2).
type copilotEvent struct {
	Event     string          `json:"hook_event_name"`
	SessionID string          `json:"session_id"`
	Cwd       string          `json:"cwd"`
	ToolName  string          `json:"tool_name"`
	Input     json.RawMessage `json:"tool_input"`
	Result    json.RawMessage `json:"tool_result"`
	Error     json.RawMessage `json:"error"`
}

func readCopilot(payload []byte) (hookPayload, bool) {
	var e copilotEvent
	if err := json.Unmarshal(payload, &e); err != nil {
		return hookPayload{}, false
	}
	p := hookPayload{SessionID: e.SessionID, Event: e.Event, Cwd: e.Cwd, ToolName: e.ToolName, Input: decodedJSON(e.Input)}
	switch e.Event {
	case "PreToolUse":
		// Copilot shows its prompt for "ask", and turns it into a deny itself where nobody can
		// answer (autopilot, the cloud agent), telling the agent so.
		p.Phase, p.CanAsk = phasePre, true
	case "PostToolUse":
		p.Phase, p.Response = phasePost, decodedJSON(e.Result)
	case "PostToolUseFailure":
		// A failed command's error text is a result the agent has read (§3).
		p.Phase, p.Response = phasePost, e.Error
	}
	return p, true
}

// decodedJSON returns raw as JSON. A JSON string that itself holds a JSON document (Cursor's
// MCP tool_input and tool_output) is decoded, so a value with escaped characters inside is
// seen as it will be used.
func decodedJSON(raw json.RawMessage) json.RawMessage {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return raw
	}
	t := strings.TrimSpace(s)
	if (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
		return json.RawMessage(t)
	}
	return raw
}

// LastRan is when the agent's hook last handled a tool result, or the zero time if it never
// has (docs/M30-agents.md §6). It is kept in the state file the after-tool event writes
// anyway, so a check before a tool pays nothing for it.
func LastRan(stateFile, agent string) time.Time {
	if agent == "" {
		agent = AgentClaude
	}
	b, err := os.ReadFile(stateFile)
	if err != nil {
		return time.Time{}
	}
	var st struct {
		Ran map[string]time.Time `json:"ran"`
	}
	if json.Unmarshal(b, &st) != nil {
		return time.Time{}
	}
	return st.Ran[agent]
}
