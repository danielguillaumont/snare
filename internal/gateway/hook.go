package gateway

// Agent hooks (docs/M18-agent-hooks.md): the gateway's checks, run from an agent's
// PreToolUse/PostToolUse hooks so they cover built-in tools (files, shell, web) as well as
// MCP. Each hook run is a short-lived process; per-session state lives in a small file.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielguillaumont/snare/internal/token"
)

// HookConfig is the file written by snare plant hook. Like a gateway config it holds tokens
// that only touch Snare and salted fingerprints, never a signing key or a honey value.
type HookConfig struct {
	CallbackURL  string   `json:"callback_url"`
	URLPath      string   `json:"url_path,omitempty"`
	Salt         string   `json:"salt,omitempty"`
	Fingerprints []string `json:"fingerprints,omitempty"`

	// Exposure warns when a honey value reaches the agent in a tool result (M16).
	Exposure *Exposure `json:"exposure,omitempty"`
	// Heartbeat holds a heartbeat token for liveness checks (snare init). Hooks don't beat on
	// their own: they only run when the agent calls a tool.
	Heartbeat *Heartbeat `json:"heartbeat,omitempty"`
	// Block denies a tool call that carries a honey value. Nil means true (§2.1).
	Block *bool `json:"block,omitempty"`
	// Contain freezes the agent after a blocked call (M8). Nil is off.
	Contain    *Contain    `json:"contain,omitempty"`
	Provenance *Provenance `json:"provenance,omitempty"`
	// Guard recognizes the user's own secrets in tool inputs (M28). Nil is off.
	Guard *Guard `json:"guard,omitempty"`
	// Files are the honey and guarded files a shell command must not send by name
	// (docs/M32-egress-by-reference.md). Paths only: the hook never opens them.
	Files []WatchedFile `json:"files,omitempty"`
	// StateFile holds per-session state between hook runs. Defaults to the config path plus
	// ".state".
	StateFile string `json:"state_file,omitempty"`
}

func (c HookConfig) blocks() bool { return c.Block == nil || *c.Block }

// LoadHookConfig reads a hook config and fills in default file paths.
func LoadHookConfig(path string) (HookConfig, error) {
	var c HookConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if c.StateFile == "" {
		c.StateFile = path + ".state"
	}
	if c.Contain != nil && c.Contain.StateFile == "" {
		c.Contain.StateFile = path + ".frozen"
	}
	return c, c.Validate()
}

func (c HookConfig) Validate() error {
	if c.CallbackURL == "" {
		return errors.New("callback_url is required")
	}
	if len(c.Fingerprints) > 0 && len(c.Salt) < 16 {
		return errors.New("fingerprints need a salt of at least 16 characters")
	}
	if c.Exposure != nil && c.Exposure.Token == "" {
		return errors.New("exposure has no token")
	}
	if c.Heartbeat != nil && c.Heartbeat.Token == "" {
		return errors.New("heartbeat has no token")
	}
	if c.Guard != nil {
		if err := c.Guard.validate(); err != nil {
			return err
		}
	}
	if c.Contain != nil {
		if c.Contain.At == "recon" {
			return errors.New("contain.at recon: hooks have no decoys; use exfiltration")
		}
		return c.Contain.validate()
	}
	return nil
}

// Gateway returns the gateway config fields a hook config shares, for callback URLs and
// snare init's liveness check (Beat).
func (c HookConfig) Gateway() Config {
	return Config{CallbackURL: c.CallbackURL, URLPath: c.URLPath, Style: "auto", Heartbeat: c.Heartbeat}
}

// Verdict is what a hook run tells the agent. Block means deny the call with exit 2; Reason is
// shown to the agent. Decision ("ask" or "deny", M28) is answered as PreToolUse JSON instead.
type Verdict struct {
	Block    bool
	Decision string
	Reason   string
}

// Hook handles one hook event.
type Hook struct {
	Cfg HookConfig
	// Agent picks the adapter (docs/M30-agents.md): AgentClaude (or empty), AgentCursor,
	// AgentCodex.
	Agent string
	// SelfCheck marks snare up's own check of the installed hook: it doesn't count as the
	// agent having run it (docs/M30-agents.md §6).
	SelfCheck bool
	// Home is the user's home for ~ in commands; empty means os.UserHomeDir.
	Home string

	via  string // set for one run: how a honey file left through a copy (M33 §4)
	HTTP *http.Client
	Log  *slog.Logger
	Now  func() time.Time
}

// hookPayload is the part of a hook event the checks use, in Claude Code's field names
// (https://code.claude.com/docs/en/hooks). Codex sends the same fields; Cursor's adapter fills
// them from its own (hook_agents.go).
type hookPayload struct {
	SessionID      string          `json:"session_id"`
	PermissionMode string          `json:"permission_mode"`
	Event          string          `json:"hook_event_name"`
	Cwd            string          `json:"cwd"`
	ToolName       string          `json:"tool_name"`
	Input          json.RawMessage `json:"tool_input"`
	Response       json.RawMessage `json:"tool_response"`

	// Set by the adapter.
	Phase   string `json:"-"` // phasePre, phasePost, or empty for an event Snare ignores
	CanAsk  bool   `json:"-"` // the agent honors an "ask" answer for this event
	Covered bool   `json:"-"` // another event already checks this call (Cursor, §3)
}

// hookBudget bounds the callbacks one hook run sends, so a dead Snare never stalls the agent
// for long (§2.2).
const hookBudget = 2 * time.Second

// Handle checks one event. It never returns an error: anything that goes wrong fails open,
// except that a call carrying a honey value is blocked whether or not Snare is reachable.
// Failing open is recorded (RecordSkip), so snare status can show it.
func (h *Hook) Handle(ctx context.Context, payload []byte) Verdict {
	v, _ := h.handle(ctx, payload)
	return v
}

func (h *Hook) handle(ctx context.Context, payload []byte) (v Verdict, p hookPayload) {
	if h.Log == nil {
		h.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	defer func() {
		if r := recover(); r != nil {
			h.Log.Error("hook check failed; call allowed", "panic", r)
			RecordSkip(h.Cfg.StateFile, fmt.Sprintf("check failed: %v", r))
			v = Verdict{}
		}
	}()
	p, ok := h.read(payload)
	if !ok {
		h.skip("event is not JSON")
		return Verdict{}, p
	}
	if p.Phase == "" || p.Covered {
		return Verdict{}, p
	}
	if p.ToolName == "" {
		h.skip(p.Event + " without a tool name")
		return Verdict{}, p
	}
	ctx, cancel := context.WithTimeout(ctx, hookBudget)
	defer cancel()
	if p.Phase == phasePre {
		return h.pre(ctx, p), p
	}
	h.post(ctx, p)
	return Verdict{}, p
}

func (h *Hook) matcher() *token.Matcher {
	if len(h.Cfg.Fingerprints) == 0 {
		return nil
	}
	set := token.FingerprintSet{}
	for _, fp := range h.Cfg.Fingerprints {
		set.Add(fp)
	}
	return token.NewMatcher(h.Cfg.Salt, set)
}

func (h *Hook) pre(ctx context.Context, p hookPayload) Verdict {
	if c := h.Cfg.Contain; c != nil && c.StateFile != "" {
		if _, frozen, err := ReadFrozen(c.StateFile); err != nil || frozen {
			return Verdict{Block: true, Reason: failedText} // fail closed, as containment must
		}
	}
	strs := stringsIn(p.Input)
	m := h.matcher()
	var body string
	ok := false
	if m != nil {
		body, ok = m.Find(strings.Join(strs, "\n"))
	}
	if !ok { // a honey value is an attack and wins; otherwise, the user's own secrets
		r := h.refs(p)
		honey := r.honey
		if honey != nil {
			if honey.Token == "" { // a config from before M32's tokens: block, nothing to call
				h.Log.Error("honey file sent by name; its config entry has no token, so no alert: run snare up")
				if h.Cfg.blocks() {
					return Verdict{Block: true, Reason: failedText}
				}
				return Verdict{}
			}
			body, ok = honey.Token, true
			h.via = r.via
		} else {
			if v := h.guardCheck(p, strs); v != nil {
				return *v
			}
			if len(r.guarded) > 0 {
				if v := h.guardRef(p, r.guarded, r.copies, r.prog); v != nil {
					return *v
				}
			}
			return Verdict{}
		}
	}
	action := ""
	if h.Cfg.blocks() {
		action = "blocked"
		if c := h.Cfg.Contain; c != nil && c.StateFile != "" {
			if err := writeFrozen(c.StateFile, Frozen{At: h.now().UTC(), Session: h.session(p.SessionID), Stage: "exfiltration", Tool: contextSafe(p.ToolName)}); err != nil {
				h.Log.Error("containment state not written", "err", err)
			} else {
				action = "frozen"
			}
		}
	}
	st := h.loadState()
	h.send(ctx, body, "egress", p, action, st.session(h.session(p.SessionID)))
	if action == "" {
		return Verdict{}
	}
	return Verdict{Block: true, Reason: failedText}
}

func (h *Hook) post(ctx context.Context, p hookPayload) {
	if len(p.Response) == 0 {
		return
	}
	strs := stringsIn(p.Response)
	if len(strs) == 0 {
		return
	}
	unlock, locked := lockFile(h.Cfg.StateFile + ".lock")
	defer unlock()
	st := h.loadState()
	sid := h.session(p.SessionID)
	sess := st.session(sid)
	tool := contextSafe(p.ToolName)

	warn := false
	if e := h.Cfg.Exposure; e != nil && e.Token != "" && !sess.exposed(tool) {
		if m := h.matcher(); m != nil {
			if _, hit := m.Find(strings.Join(strs, "\n")); hit {
				warn = true
				sess.Exposed = append(sess.Exposed, tool)
			}
		}
	}
	// The ledger entry is the longest string in the result: a file's content, a command's
	// stdout, a fetched page. That is what snare provenance find hashes.
	text := strs[0]
	for _, s := range strs[1:] {
		if len(s) > len(text) {
			text = s
		}
	}
	ent := hookInput{Tool: tool, FP: InputFingerprint(text), N: utf8.RuneCountInString(text), At: h.now()}
	if pv := h.Cfg.Provenance; pv != nil {
		src := hookSourceName(p.Input)
		if pv.Names {
			ent.Src = src
		}
		if pv.ReadLog != "" {
			e := ReadEntry{At: ent.At.UTC(), Session: sid, Tool: tool, FP: ent.FP, N: ent.N, Src: src}
			if !locked { // the state won't be saved: write this one now
				_ = AppendRead(pv.ReadLog, e)
			} else {
				st.Reads = append(st.Reads, e)
				if len(st.Reads) >= readFlushN || h.now().Sub(st.Reads[0].At) >= readFlushAge {
					if appendReads(pv.ReadLog, st.Reads) == nil {
						st.Reads = nil
					}
				}
				if n := len(st.Reads); n > readMaxHeld {
					st.Reads = st.Reads[n-readMaxHeld:]
				}
			}
		}
	}
	sess.Ledger = append(sess.Ledger, ent)
	if len(sess.Ledger) > ledgerSize {
		sess.Ledger = append(sess.Ledger[:0], sess.Ledger[len(sess.Ledger)-ledgerSize:]...)
	}
	sess.Seen = h.now()
	if !h.SelfCheck {
		agent := h.Agent
		if agent == "" {
			agent = AgentClaude
		}
		if st.Ran == nil {
			st.Ran = map[string]time.Time{}
		}
		st.Ran[agent] = sess.Seen.UTC()
	}
	if locked {
		h.saveState(st)
	}
	if warn {
		h.send(ctx, h.Cfg.Exposure.Token, layerExposure, p, "", sess)
	}
}

// send touches tok with the session context and the session's ledger, synchronously: the
// hook process exits right after.
func (h *Hook) send(ctx context.Context, tok, layer string, p hookPayload, action string, sess *hookSessionState) {
	q := url.Values{"layer": {layer}, "session": {h.session(p.SessionID)}, "tool": {contextSafe(p.ToolName)}}
	if action != "" {
		q.Set("contain", action)
	}
	if h.via != "" {
		q.Set("copy", h.via)
	}
	now := h.now()
	i := 0
	for _, in := range sess.Ledger {
		age := now.Sub(in.At)
		if age > ledgerTTL {
			continue
		}
		if age < 0 {
			age = 0
		}
		k := strconv.Itoa(i)
		q.Set("in"+k, in.Tool+"~"+in.FP+"~"+strconv.Itoa(in.N)+"~"+strconv.Itoa(int(age/time.Second)))
		if in.Src != "" {
			q.Set("src"+k, in.Src)
		}
		i++
	}
	u := touchURL(h.Cfg.Gateway(), tok, q)
	hc := h.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: hookBudget}
	}
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "snare-hook/1")
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	h.Log.Error("callback gave up", "layer", layer)
}

func (h *Hook) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// session maps an agent's session id onto the listener's charset, prefixed per agent so hook
// sessions never collide with gateway sessions or with each other.
func (h *Hook) session(id string) string {
	pre := sessionPrefix(h.Agent)
	if id == "" {
		return pre + "unknown"
	}
	s := pre + contextSafe(id)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// stringsIn returns every string value in a JSON document (object keys excluded), objects
// walked in key order so the result is deterministic. A document that is itself a string (a
// failed call's error text) is one string.
func stringsIn(raw json.RawMessage) []string {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			if t != "" {
				out = append(out, t)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(t[k])
			}
		}
	}
	walk(v)
	return out
}

// hookNameKeys are the built-in tools' arguments a source name is taken from (Read, Write and
// Edit take file_path; NotebookEdit notebook_path; WebFetch url), before the MCP ones.
var hookNameKeys = []string{"file_path", "notebook_path", "url"}

func hookSourceName(input json.RawMessage) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(input, &m) != nil {
		return ""
	}
	for _, k := range hookNameKeys {
		var s string
		if json.Unmarshal(m[k], &s) == nil && s != "" {
			return sanitizeSource(s)
		}
	}
	var cmd string
	if json.Unmarshal(m["command"], &cmd) == nil {
		return GitHubSource(cmd) // a shell command names nothing else
	}
	return sourceName(input)
}

// ── per-session state (§2.3) ──

const (
	stateMaxSessions = 64
	stateSessionTTL  = 24 * time.Hour
)

type hookInput struct {
	Tool string    `json:"tool"`
	FP   string    `json:"fp"`
	N    int       `json:"n"`
	Src  string    `json:"src,omitempty"`
	At   time.Time `json:"at"`
}

type hookSessionState struct {
	Seen    time.Time   `json:"seen"`
	Exposed []string    `json:"exposed,omitempty"`
	Ledger  []hookInput `json:"ledger,omitempty"`
}

func (s *hookSessionState) exposed(tool string) bool {
	for _, t := range s.Exposed {
		if t == tool {
			return true
		}
	}
	return false
}

type hookState struct {
	Sessions map[string]*hookSessionState `json:"sessions"`
	// Reads waiting to be moved to the read log (docs/M21-trace.md §2.1).
	Reads []ReadEntry `json:"reads,omitempty"`
	// Ran is when each agent's hook last handled a tool result (docs/M30-agents.md §6).
	Ran map[string]time.Time `json:"ran,omitempty"`
}

func (st *hookState) session(id string) *hookSessionState {
	if s, ok := st.Sessions[id]; ok {
		return s
	}
	s := &hookSessionState{}
	st.Sessions[id] = s
	return s
}

// loadState reads the state file. Anything unreadable is an empty state.
func (h *Hook) loadState() *hookState {
	st := &hookState{Sessions: map[string]*hookSessionState{}}
	if h.Cfg.StateFile == "" {
		return st
	}
	b, err := os.ReadFile(h.Cfg.StateFile)
	if err != nil || json.Unmarshal(b, st) != nil || st.Sessions == nil {
		return &hookState{Sessions: map[string]*hookSessionState{}}
	}
	return st
}

// saveState prunes idle sessions and writes the file atomically, readable by the owner only.
func (h *Hook) saveState(st *hookState) {
	if h.Cfg.StateFile == "" {
		return
	}
	now := h.now()
	for id, s := range st.Sessions {
		if now.Sub(s.Seen) > stateSessionTTL {
			delete(st.Sessions, id)
		}
	}
	for len(st.Sessions) > stateMaxSessions {
		oldest := ""
		for id, s := range st.Sessions {
			if oldest == "" || s.Seen.Before(st.Sessions[oldest].Seen) {
				oldest = id
			}
		}
		delete(st.Sessions, oldest)
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.%d.tmp", h.Cfg.StateFile, os.Getpid())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		h.Log.Error("hook state not written", "err", err)
		return
	}
	if err := os.Rename(tmp, h.Cfg.StateFile); err != nil {
		os.Remove(tmp)
		h.Log.Error("hook state not written", "err", err)
	}
}

// lockFile takes a lock file, waiting briefly. It reports whether the lock was taken; the
// returned func releases it (a no-op when it wasn't). A lock older than lockStale is from a
// run that died, and is taken over.
func lockFile(path string) (func(), bool) {
	const wait, lockStale = 250 * time.Millisecond, 5 * time.Second
	deadline := time.Now().Add(wait)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }, true
		}
		if fi, serr := os.Stat(path); serr == nil && time.Since(fi.ModTime()) > lockStale {
			os.Remove(path)
			continue
		}
		// Windows answers "access denied", not "exists", for a lock another process is just
		// deleting: that is a busy lock too.
		busy := errors.Is(err, os.ErrExist) || runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission)
		if !busy || time.Now().After(deadline) {
			return func() {}, false
		}
		time.Sleep(5 * time.Millisecond)
	}
}
