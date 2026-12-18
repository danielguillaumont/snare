package gateway

// docs/M32-egress-by-reference.md: a shell command that sends a watched file by naming it.

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/danielguillaumont/snare/internal/shellref"
)

// Kinds of watched file.
const (
	FileHoney = "honey"
	FileGuard = "guard"
)

// WatchedFile is a file a command must not send off the machine by name.
type WatchedFile struct {
	Path string `json:"path"`
	Kind string `json:"kind"`           // FileHoney or FileGuard
	Name string `json:"name,omitempty"` // guard: how the file is shown, e.g. ~/.aws/credentials
	// Token is a honey file's planted credential, for the egress alert, as the heartbeat and
	// exposure tokens above are. Never set for a guard file.
	Token string `json:"token,omitempty"`
}

// commandOf returns the shell command in a tool call's input, or "".
func commandOf(input json.RawMessage) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(input, &m) != nil {
		return ""
	}
	for _, k := range []string{"command", "cmd", "script"} {
		var s string
		if json.Unmarshal(m[k], &s) == nil && s != "" {
			return s
		}
		var parts []string // Codex sometimes sends argv
		if json.Unmarshal(m[k], &parts) == nil && len(parts) > 0 {
			return strings.Join(parts, " ")
		}
	}
	return ""
}

// refs returns the first honey file a call's command sends, if any, else the guarded files it
// sends, with the program sending them.
func (h *Hook) refs(p hookPayload) (*WatchedFile, []WatchedFile, string) {
	if len(h.Cfg.Files) == 0 {
		return nil, nil, ""
	}
	cmd := commandOf(p.Input)
	if cmd == "" {
		return nil, nil, ""
	}
	cwd := p.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	home := h.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	paths := make([]string, len(h.Cfg.Files))
	for i, f := range h.Cfg.Files {
		paths[i] = f.Path
	}
	var guarded []WatchedFile
	prog := ""
	for _, hit := range shellref.Find(cmd, shellref.Env{Cwd: cwd, Home: home, Windows: runtime.GOOS == "windows"}, paths) {
		f := h.Cfg.Files[hit.File]
		switch f.Kind {
		case FileHoney:
			return &f, nil, hit.Program
		case FileGuard:
			guarded = append(guarded, f)
			if prog == "" {
				prog = hit.Program
			}
		}
	}
	return nil, guarded, prog
}

// guardRef applies guard's mode to a command that sends the user's own secret files.
func (h *Hook) guardRef(p hookPayload, files []WatchedFile, prog string) *Verdict {
	if h.Cfg.Guard == nil {
		return nil
	}
	var names []string
	for _, f := range files {
		n := f.Name
		if n == "" {
			n = f.Path
		}
		names = append(names, n)
	}
	tool := contextSafe(p.ToolName)
	which := strings.Join(names, ", ")
	return h.guardDecide(p, names,
		fmt.Sprintf("Snare: this %s call sends your secrets file %s with %s. Allow it to run?", tool, which, prog),
		fmt.Sprintf("Snare blocked this %s call: it sends the secrets file %s from this machine with %s.", tool, which, prog))
}
