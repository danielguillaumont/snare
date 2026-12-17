package clientcfg

// Claude Code hook entries (docs/M18-agent-hooks.md §2.5): add and remove Snare's
// PreToolUse/PostToolUse hooks in a settings file, keeping everything else as it was.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// hookEvents are the events Snare's hook is registered for.
var hookEvents = []string{"PreToolUse", "PostToolUse"}

// hookTimeout is the per-run timeout written into settings, in seconds. A run takes
// milliseconds; the budget covers a slow callback (the hook gives up after 2s).
const hookTimeout = 10

// HookCommand is the settings command that runs snare hook with cfg. Paths use forward
// slashes and double quotes, which both the POSIX shells and PowerShell accept.
func HookCommand(snare, cfg string) string {
	return `"` + filepath.ToSlash(snare) + `" hook -config "` + filepath.ToSlash(cfg) + `"`
}

// AgentHookCommand is the hook command for an agent other than Claude Code
// (docs/M30-agents.md §5): HookCommand plus -agent, last, so IsSnareHook still knows it. It
// is the same string on every run, because Codex trusts a hook by its hash.
func AgentHookCommand(snare, cfg, agent string) string {
	if agent == "" || agent == "claude" {
		return HookCommand(snare, cfg)
	}
	return HookCommand(snare, cfg) + " -agent " + agent
}

// IsSnareHook reports whether a settings command runs snare hook.
func IsSnareHook(cmd string) bool {
	cmd = strings.TrimSpace(cmd)
	var exe, rest string
	if strings.HasPrefix(cmd, `"`) {
		end := strings.Index(cmd[1:], `"`)
		if end < 0 {
			return false
		}
		exe, rest = cmd[1:end+1], cmd[end+2:]
	} else {
		exe, rest, _ = strings.Cut(cmd, " ")
	}
	f := strings.Fields(rest)
	return isSnare(exe) && len(f) >= 2 && f[0] == "hook" && f[1] == "-config"
}

// InstallHooks adds Snare's hook for every event in hookEvents, or updates its command if one
// is there already. It reports whether anything changed. An empty file is an empty object.
func InstallHooks(b []byte, command string) ([]byte, bool, error) {
	top, hooks, err := settingsHooks(b)
	if err != nil {
		return nil, false, err
	}
	changed := false
	for _, ev := range hookEvents {
		groups, err := hookGroups(hooks, ev)
		if err != nil {
			return nil, false, err
		}
		found := false
		for gi, g := range groups {
			fields, err := members(g)
			if err != nil {
				return nil, false, fmt.Errorf("hooks.%s: %v", ev, err)
			}
			for fi, f := range fields {
				if f.key != "hooks" {
					continue
				}
				var hs []json.RawMessage
				if json.Unmarshal(f.raw, &hs) != nil {
					continue
				}
				for hi, h := range hs {
					hf, err := members(h)
					if err != nil {
						continue
					}
					for k, m := range hf {
						var c string
						if m.key != "command" || json.Unmarshal(m.raw, &c) != nil || !IsSnareHook(c) {
							continue
						}
						found = true
						if c != command {
							hf[k].raw = marshal(command)
							hs[hi] = object(hf)
							changed = true
						}
					}
				}
				fields[fi].raw = rawArray(hs)
			}
			groups[gi] = object(fields)
		}
		if !found {
			entry := object([]member{
				{"type", marshal("command")}, {"command", marshal(command)}, {"timeout", json.RawMessage(fmt.Sprint(hookTimeout))},
			})
			groups = append(groups, object([]member{{"matcher", marshal("*")}, {"hooks", rawArray([]json.RawMessage{entry})}}))
			changed = true
		}
		hooks = put(hooks, ev, rawArray(groups))
	}
	return render(put(top, "hooks", object(hooks))), changed, nil
}

// UninstallHooks removes every hook whose command runs snare hook, then any group, event and
// hooks object left empty by that. It returns how many hooks it removed.
func UninstallHooks(b []byte) ([]byte, int, error) {
	top, hooks, err := settingsHooks(b)
	if err != nil {
		return nil, 0, err
	}
	removed := 0
	var keep []member
	for _, ev := range hooks {
		var groups []json.RawMessage
		if json.Unmarshal(ev.raw, &groups) != nil {
			keep = append(keep, ev)
			continue
		}
		var out []json.RawMessage
		for _, g := range groups {
			fields, err := members(g)
			if err != nil {
				out = append(out, g)
				continue
			}
			empty := false
			for fi, f := range fields {
				var hs []json.RawMessage
				if f.key != "hooks" || json.Unmarshal(f.raw, &hs) != nil {
					continue
				}
				var left []json.RawMessage
				for _, h := range hs {
					var c struct {
						Command string `json:"command"`
					}
					if json.Unmarshal(h, &c) == nil && IsSnareHook(c.Command) {
						removed++
						continue
					}
					left = append(left, h)
				}
				fields[fi].raw = rawArray(left)
				empty = len(left) == 0
			}
			if !empty {
				out = append(out, object(fields))
			}
		}
		if len(out) > 0 {
			keep = append(keep, member{ev.key, rawArray(out)})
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

// settingsHooks parses a settings file and its hooks object (empty when absent).
func settingsHooks(b []byte) (top, hooks []member, err error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil, nil
	}
	if top, err = members(b); err != nil {
		return nil, nil, fmt.Errorf("settings are not plain JSON (%v); edit them by hand", err)
	}
	for _, m := range top {
		if m.key == "hooks" {
			if hooks, err = members(m.raw); err != nil {
				return nil, nil, errors.New("settings: hooks is not an object")
			}
		}
	}
	return top, hooks, nil
}

func hookGroups(hooks []member, ev string) ([]json.RawMessage, error) {
	for _, m := range hooks {
		if m.key == ev {
			var gs []json.RawMessage
			if err := json.Unmarshal(m.raw, &gs); err != nil {
				return nil, fmt.Errorf("settings: hooks.%s is not an array", ev)
			}
			return gs, nil
		}
	}
	return nil, nil
}

func put(ms []member, key string, raw json.RawMessage) []member {
	for i := range ms {
		if ms[i].key == key {
			ms[i].raw = raw
			return ms
		}
	}
	return append(ms, member{key, raw})
}

func drop(ms []member, key string) []member {
	var out []member
	for _, m := range ms {
		if m.key != key {
			out = append(out, m)
		}
	}
	return out
}

func rawArray(xs []json.RawMessage) json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, x := range xs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(x)
	}
	b.WriteByte(']')
	return b.Bytes()
}

func render(top []member) []byte {
	var out bytes.Buffer
	if err := json.Indent(&out, object(top), "", "  "); err != nil {
		panic(err) // object() only joins values that already parsed
	}
	out.WriteByte('\n')
	return out.Bytes()
}
