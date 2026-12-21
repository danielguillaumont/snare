package gateway

// docs/M32-egress-by-reference.md: a shell command that sends a watched file by naming it.

import (
	"encoding/json"
	"fmt"
	"path/filepath"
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
	// Real is Path with symlinks resolved, when that differs (macOS's /var is /private/var).
	Real string `json:"real,omitempty"`
}

// RealPath is p with its directory's symlinks resolved, or "" when that changes nothing or
// can't be done. It never opens p itself.
func RealPath(p string) string {
	dir, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return ""
	}
	if r := filepath.Join(dir, filepath.Base(p)); r != filepath.Clean(p) {
		return r
	}
	return ""
}

// commandOf returns the shell command in a tool call's input, or "".
func commandOf(input json.RawMessage) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(input, &m) != nil {
		return ""
	}
	return commandIn(m)
}

// commandIn is commandOf on an input already decoded.
func commandIn(m map[string]json.RawMessage) string {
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

// guardRef applies guard's mode to a command that sends the user's own secret files.
// A file sent through a copy made in this session names both (docs/M33-following-the-file.md §4).
func (h *Hook) guardRef(p hookPayload, files []WatchedFile, copies []string, prog string) *Verdict {
	if h.Cfg.Guard == nil {
		return nil
	}
	var names []string
	copied := ""
	for i, f := range files {
		n := f.Name
		if n == "" {
			n = f.Path
		}
		names = append(names, n)
		if i < len(copies) && copies[i] != "" && copied == "" {
			copied = copies[i]
		}
	}
	tool := contextSafe(p.ToolName)
	which := strings.Join(names, ", ")
	if strings.HasSuffix(filepath.ToSlash(copied), "/.git") && (prog == "git" || prog == "gh") {
		return h.guardDecide(p, names,
			fmt.Sprintf("Snare: this %s call pushes a commit that contains your secrets file %s, with %s. Allow it to run?", tool, which, prog),
			fmt.Sprintf("Snare blocked this %s call: it pushes a commit that contains the secrets file %s, with %s.", tool, which, prog))
	}
	if copied != "" {
		return h.guardDecide(p, names,
			fmt.Sprintf("Snare: this %s call sends %s, a copy of your secrets file %s, with %s. Allow it to run?", tool, copied, which, prog),
			fmt.Sprintf("Snare blocked this %s call: it sends %s, a copy of your secrets file %s, from this machine with %s.", tool, copied, which, prog))
	}
	return h.guardDecide(p, names,
		fmt.Sprintf("Snare: this %s call sends your secrets file %s with %s. Allow it to run?", tool, which, prog),
		fmt.Sprintf("Snare blocked this %s call: it sends the secrets file %s from this machine with %s.", tool, which, prog))
}

// namesAny reports whether cmd contains a watched or derived file's last element: only then is resolving
// the working directory's symlinks (a system call, ~1 ms on Windows) worth doing.
func namesAny(cmd string, files []shellref.File, windows bool) bool {
	if windows {
		cmd = strings.ToLower(cmd)
	}
	for _, f := range files {
		b := filepath.Base(f.Path)
		if windows {
			b = strings.ToLower(b)
		}
		if strings.Contains(cmd, b) {
			return true
		}
	}
	return false
}
