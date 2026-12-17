package clientcfg

// Cursor hook entries (docs/M30-agents.md §5): ~/.cursor/hooks.json holds
// {"version": 1, "hooks": {"<event>": [{"command": ...}, ...]}}, a flat list per event with
// no matcher groups (https://cursor.com/docs/agent/hooks, read 2026-12-17). Snare adds its
// entries and removes them, keeping everything else as it was.

import (
	"encoding/json"
	"fmt"
)

// cursorEvents are the events Snare registers in Cursor: the two that can ask, the generic
// one for every other tool, and the one after a tool.
var cursorEvents = []string{"beforeShellExecution", "beforeMCPExecution", "preToolUse", "postToolUse"}

// InstallCursorHooks adds Snare's hook for every event in cursorEvents, or updates its
// command if one is there already. It reports whether anything changed. An empty file is an
// empty object; a file without "version" gets "version": 1, which Cursor requires.
func InstallCursorHooks(b []byte, command string) ([]byte, bool, error) {
	top, hooks, err := settingsHooks(b)
	if err != nil {
		return nil, false, err
	}
	changed := false
	hasVersion := false
	for _, m := range top {
		hasVersion = hasVersion || m.key == "version"
	}
	if !hasVersion {
		top = append([]member{{"version", json.RawMessage("1")}}, top...)
		changed = true
	}
	for _, ev := range cursorEvents {
		entries, err := hookGroups(hooks, ev)
		if err != nil {
			return nil, false, err
		}
		found := false
		for i, e := range entries {
			fields, err := members(e)
			if err != nil {
				return nil, false, fmt.Errorf("hooks.%s: %v", ev, err)
			}
			for k, f := range fields {
				var c string
				if f.key != "command" || json.Unmarshal(f.raw, &c) != nil || !IsSnareHook(c) {
					continue
				}
				found = true
				if c != command {
					fields[k].raw = marshal(command)
					entries[i] = object(fields)
					changed = true
				}
			}
		}
		if !found {
			entries = append(entries, object([]member{{"command", marshal(command)}, {"timeout", json.RawMessage(fmt.Sprint(hookTimeout))}}))
			changed = true
		}
		hooks = put(hooks, ev, rawArray(entries))
	}
	return render(put(top, "hooks", object(hooks))), changed, nil
}

// UninstallCursorHooks removes every entry whose command runs snare hook, then any event and
// hooks object left empty. "version" stays. It returns how many entries it removed.
func UninstallCursorHooks(b []byte) ([]byte, int, error) {
	top, hooks, err := settingsHooks(b)
	if err != nil {
		return nil, 0, err
	}
	removed := 0
	var keep []member
	for _, ev := range hooks {
		var entries []json.RawMessage
		if json.Unmarshal(ev.raw, &entries) != nil {
			keep = append(keep, ev)
			continue
		}
		var left []json.RawMessage
		for _, e := range entries {
			var c struct {
				Command string `json:"command"`
			}
			if json.Unmarshal(e, &c) == nil && IsSnareHook(c.Command) {
				removed++
				continue
			}
			left = append(left, e)
		}
		if len(left) > 0 {
			keep = append(keep, member{ev.key, rawArray(left)})
		}
	}
	if removed == 0 {
		return b, 0, nil
	}
	if len(keep) == 0 {
		top = drop(top, "hooks")
	} else {
		top = put(top, "hooks", object(keep))
	}
	return render(top), removed, nil
}

// CursorHookInstalled reports whether a Cursor hooks file runs command for every event Snare
// registers.
func CursorHookInstalled(b []byte, command string) bool {
	var f struct {
		Hooks map[string][]struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if json.Unmarshal(b, &f) != nil {
		return false
	}
	for _, ev := range cursorEvents {
		ok := false
		for _, e := range f.Hooks[ev] {
			ok = ok || e.Command == command
		}
		if !ok {
			return false
		}
	}
	return true
}

// ClaudeHookInstalled reports whether a Claude Code or Codex settings file runs command for
// both PreToolUse and PostToolUse.
func ClaudeHookInstalled(b []byte, command string) bool {
	var s struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if json.Unmarshal(b, &s) != nil {
		return false
	}
	for _, ev := range hookEvents {
		ok := false
		for _, g := range s.Hooks[ev] {
			for _, h := range g.Hooks {
				ok = ok || h.Command == command
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// SnareHookCommands returns every snare hook command in a hooks or settings file, in either
// layout, in file order.
func SnareHookCommands(b []byte) []string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if c, ok := t["command"].(string); ok && IsSnareHook(c) {
				out = append(out, c)
			}
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	walk(v)
	return out
}
