package gateway

// docs/M33-following-the-file.md: copies, archives and scripts made from a watched file in
// the same agent session, kept as paths in the session state, so a later send of one gets the
// watched file's own answer.

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/danielguillaumont/snare/internal/shellref"
)

// DerivedFile is a file made from a watched one in an agent session (§2). Paths only. They
// live beside the hook state, one per line, in a file read on every shell call: a line format
// parses in microseconds where the JSON state takes far longer.
type DerivedFile struct {
	Session string
	Path    string
	From    string // fromID of the watched file's path
	Via     string // the program that made it: cp, tar, script, …
	Run     bool
	List    bool  // names of watched files, not their contents (M37)
	At      int64 // Unix seconds
}

func (h *Hook) derivedFile() string { return h.Cfg.StateFile + ".derived" }

// loadDerived reads every session's derived files. Anything unreadable is none.
func (h *Hook) loadDerived() []DerivedFile {
	if h.Cfg.StateFile == "" {
		return nil
	}
	b, err := os.ReadFile(h.derivedFile())
	if err != nil {
		return nil
	}
	var out []DerivedFile
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.SplitN(l, "\t", 6)
		if len(f) != 6 {
			continue
		}
		at, _ := strconv.ParseInt(f[1], 10, 64)
		out = append(out, DerivedFile{Session: f[0], At: at, Run: f[2] == "1", List: f[2] == "L", Via: f[3], From: f[4], Path: f[5]})
	}
	return out
}

func (h *Hook) saveDerived(all []DerivedFile) error {
	var b strings.Builder
	for _, d := range all {
		run := "0"
		if d.Run {
			run = "1"
		} else if d.List {
			run = "L" // a list of names (M37)
		}
		b.WriteString(d.Session + "\t" + strconv.FormatInt(d.At, 10) + "\t" + run + "\t" + d.Via + "\t" + d.From + "\t" + d.Path + "\n")
	}
	tmp := fmt.Sprintf("%s.%d.tmp", h.derivedFile(), os.Getpid())
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, h.derivedFile()); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

const (
	derivedPerSession = 64
	derivedTotal      = 256
)

// fileWrite is a file the agent writes with its own tools.
type fileWrite struct{ path, text string }

// writesOf returns the files a tool call writes: Write, Edit and MultiEdit in Claude Code,
// Cursor's write, Copilot's create and edit, and Codex's apply_patch.
func writesOf(p hookPayload, m map[string]json.RawMessage) []fileWrite {
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(m[k], &s)
		return s
	}
	if c := str("command"); p.ToolName == "apply_patch" || strings.HasPrefix(c, "*** Begin Patch") {
		return patchWrites(c)
	}
	path := ""
	for _, k := range []string{"file_path", "path", "filePath", "target_file", "filename"} {
		if path = str(k); path != "" {
			break
		}
	}
	if path == "" {
		return nil
	}
	var texts []string
	for _, k := range []string{"content", "contents", "file_text", "new_string", "new_str", "text", "code_edit"} {
		if s := str(k); s != "" {
			texts = append(texts, s)
		}
	}
	var edits []struct {
		New string `json:"new_string"`
	}
	if json.Unmarshal(m["edits"], &edits) == nil {
		for _, e := range edits {
			texts = append(texts, e.New)
		}
	}
	if len(texts) == 0 {
		return nil
	}
	return []fileWrite{{path, strings.Join(texts, "\n")}}
}

// patchWrites reads the added lines of each file in a Codex patch.
func patchWrites(patch string) []fileWrite {
	var out []fileWrite
	for _, l := range strings.Split(patch, "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.HasPrefix(l, "*** Add File: "), strings.HasPrefix(l, "*** Update File: "):
			_, p, _ := strings.Cut(l, ": ")
			out = append(out, fileWrite{path: strings.TrimSpace(p)})
		case strings.HasPrefix(l, "+") && len(out) > 0:
			w := &out[len(out)-1]
			w.text += l[1:] + "\n"
		}
	}
	return out
}

// refFound is what refs found in a call.
type refFound struct {
	honey   *WatchedFile
	via     string // for a honey file sent through a copy: "cp-curl", for the alert
	guarded []WatchedFile
	copies  []string // per guarded file: the copy that was sent, or ""
	prog    string
}

// refs finds the watched files a call sends by name or through a file derived from them, and
// records the files it derives.
func (h *Hook) refs(p hookPayload) refFound {
	if len(h.Cfg.Files) == 0 {
		return refFound{}
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(p.Input, &m) != nil {
		return refFound{}
	}
	// A write matters only as a script that names a honey file, which the undecoded input
	// already shows: most writes skip decoding their content.
	var writes []fileWrite
	if namesHoney(string(p.Input), h.Cfg.Files) {
		writes = writesOf(p, m)
	}
	cmd := ""
	if len(writes) == 0 && p.ToolName != "apply_patch" {
		cmd = commandIn(m)
	}
	if cmd == "" && len(writes) == 0 {
		return refFound{}
	}
	cwd := p.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	home := h.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	env := shellref.Env{Cwd: cwd, Home: home, Windows: runtime.GOOS == "windows"}
	isGit := shellref.MightGit(cmd)
	if isGit {
		env.Git = repo{skip: func(why string) { RecordSkip(h.Cfg.StateFile, why) }}
	}
	sid := h.session(p.SessionID)

	// The watched files by path and resolved path, then this session's derived files.
	var files []shellref.File
	var origin []int      // index into Cfg.Files
	var sentPath []string // a derived file's own path, else ""
	var made []string     // a derived file's program, else ""
	for i, f := range h.Cfg.Files {
		files = append(files, shellref.File{Path: f.Path, Honey: f.Kind == FileHoney})
		origin, sentPath, made = append(origin, i), append(sentPath, ""), append(made, "")
		if f.Real != "" {
			files = append(files, shellref.File{Path: f.Real, Honey: f.Kind == FileHoney})
			origin, sentPath, made = append(origin, i), append(sentPath, ""), append(made, "")
		}
	}
	var ids map[string]int
	for _, d := range h.loadDerivedFor(cmd, sid) {
		if ids == nil {
			ids = make(map[string]int, len(h.Cfg.Files))
			for i, f := range h.Cfg.Files {
				ids[fromID(f.Path)] = i
			}
		}
		{
			if i, ok := ids[d.From]; ok {
				files = append(files, shellref.File{Path: d.Path, Honey: h.Cfg.Files[i].Kind == FileHoney, Run: d.Run,
					Pattern: strings.Contains(d.Path, "*"), List: d.List, Names: h.Cfg.Files[i].Path, Made: true})
				origin, sentPath, made = append(origin, i), append(sentPath, d.Path), append(made, d.Via)
			}
		}
	}

	var fresh []DerivedFile
	for _, w := range writes {
		if !namesHoney(w.text, h.Cfg.Files) {
			continue // the cheap test first: a script that names no honey file isn't followed
		}
		path := w.path
		if !filepath.IsAbs(path) && !strings.HasPrefix(path, "/") {
			path = filepath.Join(cwd, path)
		}
		names := shellref.ScriptNames(w.text, env, files)
		if len(names) == 0 { // the directory may be reported through a symlink, as below
			if real, err := filepath.EvalSymlinks(cwd); err == nil && real != cwd {
				e := env
				e.Cwd = real
				names = shellref.ScriptNames(w.text, e, files)
			}
		}
		for _, k := range names {
			d := DerivedFile{Path: filepath.ToSlash(path), From: fromID(h.Cfg.Files[origin[k]].Path), Via: "script", Run: true}
			fresh = append(fresh, d)
			if real := RealPath(path); real != "" { // run later from the resolved directory
				d.Path = filepath.ToSlash(real)
				fresh = append(fresh, d)
			}
		}
	}

	if isGit {
		for i := range files {
			files[i].ID = fromID(h.Cfg.Files[origin[i]].Path)
		}
	}

	var res shellref.Result
	if cmd != "" {
		res = shellref.Analyze(cmd, env, files)
		if len(res.Hits) == 0 && len(res.Derived) == 0 && len(res.Dropped) == 0 &&
			(isGit && gitMayFind(cmd, sentPath) || namesAny(cmd, files, env.Windows) || shellref.MightTakeDir(cmd)) {
			// The agent may report its directory through a symlink that the watched or derived
			// paths don't use. Only a command that names one, or takes a whole directory, pays
			// for the system calls.
			if real, err := filepath.EvalSymlinks(cwd); err == nil && real != cwd {
				env.Cwd = real
				res = shellref.Analyze(cmd, env, files)
			}
		}
		for _, d := range res.Derived {
			fresh = append(fresh, DerivedFile{Path: d.Path, From: fromID(h.Cfg.Files[origin[d.From]].Path), Via: d.Via, Run: d.Run, List: d.List})
		}
	}
	var gone []DerivedFile
	for _, k := range res.Dropped {
		if sentPath[k] != "" {
			gone = append(gone, DerivedFile{Path: sentPath[k], From: fromID(h.Cfg.Files[origin[k]].Path)})
		}
	}
	if len(fresh)+len(gone) > 0 {
		h.recordDerived(sid, fresh, gone...)
	}

	var out refFound
	for _, hit := range res.Hits {
		f := h.Cfg.Files[origin[hit.File]]
		copyPath, via := sentPath[hit.File], made[hit.File]
		if hit.Via != "" { // made in this very command
			via, copyPath = hit.Via, hit.Path
		}
		switch f.Kind {
		case FileHoney:
			if out.honey == nil {
				out.honey, out.prog = &f, hit.Program
				if via != "" {
					out.via = contextSafe(via + "-" + hit.Program)
				}
			}
		case FileGuard:
			out.guarded = append(out.guarded, f)
			out.copies = append(out.copies, copyPath)
			if out.prog == "" {
				out.prog = hit.Program
			}
		}
	}
	if out.honey != nil {
		out.guarded, out.copies = nil, nil
	}
	return out
}

// gitMayFind reports whether a git command that found nothing is worth trying again from the
// resolved directory: it stages or commits, or this session has something in a repository.
func gitMayFind(cmd string, derived []string) bool {
	for _, k := range []string{" add", " stage", " commit"} {
		if strings.Contains(cmd, k) {
			return true
		}
	}
	for _, p := range derived {
		if strings.HasSuffix(p, "/.git") || strings.HasSuffix(p, "/.git/index") {
			return true
		}
	}
	return false
}

// namesHoney reports whether text contains a honey file's last element.
func namesHoney(text string, files []WatchedFile) bool {
	lower := ""
	for _, f := range files {
		if f.Kind != FileHoney {
			continue
		}
		b := filepath.Base(f.Path)
		if runtime.GOOS == "windows" {
			if lower == "" {
				lower = strings.ToLower(text)
			}
			if strings.Contains(lower, strings.ToLower(b)) {
				return true
			}
		} else if strings.Contains(text, b) {
			return true
		}
	}
	return false
}

// fromID names a watched file in the state by a short hash of its path, which keeps 256
// entries under 64 KB (§7.8). It only tells watched files apart; the path itself is in the
// config next to it.
func fromID(p string) string {
	p = filepath.ToSlash(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	f := fnv.New64a()
	f.Write([]byte(p))
	return strconv.FormatUint(f.Sum64(), 36)
}

func samePath(a, b string) bool {
	a, b = filepath.ToSlash(a), filepath.ToSlash(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// loadDerivedFor returns this session's derived files, when the command could use one: one
// that sends, runs or makes a file. Others skip the read.
func (h *Hook) loadDerivedFor(cmd, sid string) []DerivedFile {
	if cmd == "" || !shellref.MightSend(cmd) && !mightMake(cmd) && !mightRun(cmd) && !shellref.MightGit(cmd) {
		return nil
	}
	var out []DerivedFile
	for _, d := range h.loadDerived() {
		if d.Session == sid {
			out = append(out, d)
		}
	}
	return out
}

// mightRun is a cheap test for a command that could run a script: ./run.sh, deno run s.ts.
func mightRun(cmd string) bool {
	c := strings.ToLower(cmd)
	for _, k := range []string{"./", ".\\", "deno", "bun", "bash", "sh ", "zsh", "pwsh", "powershell", "source ", ". ",
		".sh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb", ".pl"} {
		if strings.Contains(c, k) {
			return true
		}
	}
	return false
}

// mightMake is a cheap test for a command that could copy, archive or redirect a file, or remove
// a copy (M40 rule 2).
func mightMake(cmd string) bool {
	if strings.ContainsAny(cmd, ">") {
		return true
	}
	c := strings.ToLower(cmd)
	for _, k := range []string{"rm ", "unlink ", "cp ", "mv ", "copy", "move", "install ", "ln ", "ditto", "rsync", "rename",
		"tar ", "zip", "7z", "gzip", "bzip2", "xz ", "zstd", "base64", "base32", "xxd", "openssl", "gpg", "tee", "set-content", "out-file", "add-content"} {
		if strings.Contains(c, k) {
			return true
		}
	}
	return false
}

// recordDerived adds derived files to a session, newest last, within the caps (§2): 64 per
// session, 256 in all, none older than a day. If the file can't be locked or written, nothing
// is recorded and the checks are unchanged (§6).
//
// gone are removed first: files unstaged from a repository (M34 §2).
func (h *Hook) recordDerived(sid string, fresh []DerivedFile, gone ...DerivedFile) {
	if h.Cfg.StateFile == "" {
		return
	}
	unlock, locked := lockFile(h.derivedFile() + ".lock")
	defer unlock()
	if !locked {
		h.Log.Error("hook state busy; derived files not recorded", "n", len(fresh))
		RecordSkip(h.Cfg.StateFile, "hook state busy: a copy of a watched file was not recorded")
		return
	}
	now := h.now().Unix()
	all := h.loadDerived()
	for _, d := range gone {
		kept := all[:0]
		for _, e := range all {
			if e.Session != sid || !samePath(e.Path, d.Path) || e.From != d.From {
				kept = append(kept, e)
			}
		}
		all = kept
	}
	for _, d := range fresh {
		if strings.ContainsAny(d.Path, "\t\r\n") || strings.ContainsAny(d.Via, "\t\r\n") {
			continue
		}
		d.Session, d.At = sid, now
		kept := all[:0]
		for _, e := range all {
			if e.Session != sid || !samePath(e.Path, d.Path) || e.From != d.From {
				kept = append(kept, e)
			}
		}
		all = append(kept, d)
	}
	// Oldest first throughout: drop the expired, then each session's excess, then the oldest
	// of other sessions until the total fits; this session's own only if it alone is over.
	per := map[string]int{}
	for _, d := range all {
		per[d.Session]++
	}
	total := len(all)
	kept := all[:0]
	for _, d := range all {
		switch {
		case now-d.At > int64(stateSessionTTL.Seconds()), per[d.Session] > derivedPerSession:
			per[d.Session]--
			total--
		case total > derivedTotal && d.Session != sid:
			per[d.Session]--
			total--
		default:
			kept = append(kept, d)
		}
	}
	all = kept
	if total > derivedTotal {
		all = all[total-derivedTotal:]
	}
	if err := h.saveDerived(all); err != nil {
		h.Log.Error("derived files not written", "err", err)
	}
}
