package shellref

// Following a watched file through the steps an attacker adds before the send
// (docs/M33-following-the-file.md §3): copies and moves, redirects, archives and encoders,
// variables set in the same command, and scripts that name a honey file. From the text only.

import (
	"path"
	"strings"
)

// File is one path a command may send or derive from.
type File struct {
	Path  string
	Honey bool // a script that names it and calls the network is followed (§3, class D)
	Run   bool // a script: running it sends its source, sending its text does not
	// ID is the same for a watched file and everything derived from it, so that unstaging one
	// by name finds its staged entry (M34 §2). Only git commands use it.
	ID string
}

// Derived is a file a command makes from one of the files passed to Analyze.
type Derived struct {
	Path string // absolute and normalized, as Analyze compares paths
	From int    // index into the files passed to Analyze
	Via  string // the program that made it: cp, tar, base64, script, …
	Run  bool
}

// Result is what Analyze found.
type Result struct {
	Hits    []Hit
	Derived []Derived
	Dropped []int // files passed to Analyze that the command removed: unstaged entries
}

type fileMeta struct {
	from  int // the input file this one comes from (itself for an input)
	via   string
	run   bool
	honey bool
	id    string
}

func newFinder(env Env, files []File) *finder {
	f := &finder{env: env, raw: make([]string, len(files)), meta: make([]fileMeta, len(files)),
		bases: make(map[string]bool, len(files)), seen: map[int]bool{}, inputs: len(files)}
	for i, x := range files {
		f.raw[i] = x.Path
		f.meta[i] = fileMeta{from: i, run: x.Run, honey: x.Honey, id: x.ID}
		f.bases[f.base(x.Path)] = true
	}
	return f
}

func (f *finder) ensureFiles() {
	if f.files != nil {
		return
	}
	f.files = make([]string, len(f.raw))
	for i, p := range f.raw {
		f.files[i] = f.norm(p)
	}
}

// deriveHints are programs that can take a whole directory, which names no file itself.
var deriveHints = []string{"tar", "zip", "7z", "compress-archive", "cp ", "mv ", "copy", "move", "rsync", "ditto"}

// mightDerive lets a command that names no file and runs no archiver skip parsing.
func (f *finder) mightDerive(cmd string) bool {
	c := cmd
	if f.env.Windows {
		c = strings.ToLower(cmd)
	}
	for b := range f.bases {
		if b != "" && strings.Contains(c, b) {
			return true
		}
	}
	return MightTakeDir(cmd) || f.env.Git != nil && MightGit(cmd)
}

// MightTakeDir is a cheap test for a command that could copy or archive a whole directory.
func MightTakeDir(cmd string) bool {
	lc := strings.ToLower(cmd)
	for _, h := range deriveHints {
		if strings.Contains(lc, h) {
			return true
		}
	}
	return false
}

// hit records a send of file k. A script's own text isn't a secret: it counts only when run.
func (f *finder) hit(k int, prog string, ran bool) {
	m := f.meta[k]
	if m.run && !ran {
		return
	}
	if f.seen[m.from] {
		return
	}
	f.seen[m.from] = true
	h := Hit{File: m.from, Program: prog, Via: m.via}
	if m.via != "" {
		h.Path = f.raw[k]
	}
	f.hits = append(f.hits, h)
}

// add records that the command makes p (absolute, normalized) from file k.
func (f *finder) add(p string, k int, via string, run bool) {
	if p == "" || isNull(p) {
		return
	}
	f.ensureFiles()
	root := f.meta[k].from
	for j, q := range f.files {
		if q == p && f.meta[j].from == root {
			return
		}
	}
	f.raw = append(f.raw, p)
	f.files = append(f.files, p)
	f.bases[f.base(p)] = true
	f.meta = append(f.meta, fileMeta{from: root, via: via, run: run, honey: f.meta[k].honey, id: f.meta[k].id})
	f.derived = append(f.derived, Derived{Path: p, From: root, Via: via, Run: run})
}

func isNull(p string) bool {
	p = strings.ToLower(p)
	return p == "/dev/null" || p == "nul" || p == "$null" || p == "/dev/stdout" || p == "/dev/stderr"
}

// ── variables (class C) ──

// assign records a stage that only sets variables to literal values (f=.env; export F=x;
// PowerShell $f = "x") and reports whether the stage was nothing else.
func (f *finder) assign(words []word) bool {
	if len(words) == 0 {
		return false
	}
	if len(words) >= 3 && strings.HasPrefix(words[0].text, "$") && words[1].text == "=" && !strings.Contains(words[0].text, ":") {
		if len(words) == 3 && len(words[2].subs) == 0 {
			f.setVar(words[0].text[1:], words[2].text)
		}
		return true
	}
	ws, decl := words, false
	switch words[0].text {
	case "export", "declare", "typeset", "local", "readonly":
		ws, decl = words[1:], true
	}
	set := false
	for _, w := range ws {
		if decl && strings.HasPrefix(w.text, "-") {
			continue
		}
		i := strings.IndexByte(w.text, '=')
		if i <= 0 || !isName(w.text[:i]) {
			return false
		}
		if len(w.subs) == 0 {
			f.setVar(w.text[:i], w.text[i+1:])
		} else {
			delete(f.vars, w.text[:i]) // set by a command: unknown (§5)
		}
		set = true
	}
	return set
}

func (f *finder) setVar(name, value string) {
	if f.vars == nil {
		f.vars = map[string]string{}
	}
	f.vars[name] = f.expand(value)
	f.vars[strings.ToLower(name)] = f.vars[name] // PowerShell's names have no case
}

func isName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return s != ""
}

// expand replaces $name and ${name} with values assigned earlier in the command. Anything
// else stays as written, and resolve then treats it as unknown.
func (f *finder) expand(t string) string {
	if len(f.vars) == 0 || !strings.Contains(t, "$") {
		return t
	}
	var b strings.Builder
	for i := 0; i < len(t); {
		if t[i] != '$' {
			b.WriteByte(t[i])
			i++
			continue
		}
		name, end := "", i+1
		if end < len(t) && t[end] == '{' {
			if j := strings.IndexByte(t[end:], '}'); j > 0 {
				name, end = t[end+1:end+j], end+j+1
			}
		} else {
			for end < len(t) && (t[end] == '_' || t[end] >= 'a' && t[end] <= 'z' || t[end] >= 'A' && t[end] <= 'Z' || end > i+1 && t[end] >= '0' && t[end] <= '9') {
				end++
			}
			name = t[i+1 : end]
		}
		v, ok := f.vars[name]
		if !ok {
			v, ok = f.vars[strings.ToLower(name)]
		}
		if name == "" || !ok {
			b.WriteByte('$')
			i++
			continue
		}
		b.WriteString(v)
		i = end
	}
	return b.String()
}

// ── deriving (classes A, B and D) ──

// derive records the files a stage makes from watched or derived files.
func (f *finder) derive(prog string, args []word, st stage, up []stage, cwd string) {
	// What flows into the stage on stdin.
	inflow := func() []int {
		var in []int
		if st.stdin != nil {
			in = append(in, f.match(st.stdin.text, cwd)...)
		}
		for _, u := range up {
			in = append(in, f.emits(u, cwd)...)
		}
		return in
	}
	// A here-document or here-string written to a file: a script, if it names a honey file
	// and calls the network.
	script := func(dest string) {
		if st.here == nil || dest == "" {
			return
		}
		for _, k := range f.scriptNames(st.here.text, cwd) {
			f.add(f.resolve(dest, cwd), k, "script", true)
		}
	}

	via := prog
	if via == "" && st.group != nil {
		via = "sh" // { cat .env; } > x
	}
	if st.out != "" && via != "" {
		d := f.resolve(st.out, cwd)
		content := f.emits(st, cwd)
		if readers[prog] {
			content = append(content, inflow()...)
		}
		for _, k := range content {
			if !f.meta[k].run {
				f.add(d, k, via, false)
			}
		}
		script(st.out)
	}

	switch {
	case prog == "tee" || prog == "tee-object":
		pos, vals := split(args, map[string]bool{"-filepath": true, "-path": true, "-variable": true, "-literalpath": true})
		targets := append(pos, append(vals["-filepath"], vals["-path"]...)...)
		for _, t := range targets {
			for _, k := range inflow() {
				if !f.meta[k].run {
					f.add(f.resolve(t, cwd), k, "tee", false)
				}
			}
			script(t)
		}
	case prog == "set-content" || prog == "out-file" || prog == "add-content" || prog == "sc" || prog == "ac":
		pos, vals := split(args, map[string]bool{"-path": true, "-filepath": true, "-literalpath": true, "-value": true, "-encoding": true})
		var t string
		for _, k := range []string{"-path", "-filepath", "-literalpath"} {
			if len(vals[k]) > 0 {
				t = vals[k][0]
			}
		}
		if t == "" && len(pos) > 0 {
			t = pos[0]
		}
		for _, k := range inflow() {
			if !f.meta[k].run {
				f.add(f.resolve(t, cwd), k, prog, false)
			}
		}
	case copyLike[prog]:
		f.copies(prog, args, cwd)
	default:
		f.archives(prog, args, cwd)
	}
}

var copyLike = map[string]bool{"cp": true, "copy": true, "copy-item": true, "cpi": true, "mv": true, "move": true,
	"move-item": true, "mi": true, "install": true, "ln": true, "ditto": true, "rsync": true,
	"rename-item": true, "ren": true, "rni": true}

var copyTakes = map[string]bool{"-t": true, "--target-directory": true, "-S": true, "--suffix": true,
	"-m": true, "--mode": true, "-o": true, "--owner": true, "-g": true, "--group": true,
	"-e": true, "--rsh": true, "--exclude": true, "--include": true, "--filter": true,
	"-path": true, "-literalpath": true, "-destination": true, "-newname": true, "-filter": true,
	"-include": true, "-exclude": true, "-credential": true}

// split separates arguments into positionals and the values of flags in takes. A single-dash
// flag longer than one letter (PowerShell's -Destination) compares without case;
// --flag=value and -Flag:value are split.
func split(args []word, takes map[string]bool) ([]string, map[string][]string) {
	var pos []string
	vals := map[string][]string{}
	for i := 0; i < len(args); i++ {
		t := args[i].text
		if !strings.HasPrefix(t, "-") || t == "-" {
			pos = append(pos, t)
			continue
		}
		key := t
		if len(t) > 2 && t[1] != '-' {
			key = strings.ToLower(t)
		}
		if k, _, ok := strings.Cut(key, "="); ok && takes[k] {
			vals[k] = append(vals[k], t[len(k)+1:])
			continue
		}
		if k, _, ok := strings.Cut(key, ":"); ok && takes[k] {
			vals[k] = append(vals[k], t[len(k)+1:])
			continue
		}
		if takes[key] && i+1 < len(args) {
			i++
			vals[key] = append(vals[key], args[i].text)
		}
	}
	return pos, vals
}

func (f *finder) copies(prog string, args []word, cwd string) {
	if prog == "rsync" {
		for _, a := range args {
			if isRemote(a.text) {
				return // a send, handled as one
			}
		}
	}
	pos, vals := split(args, copyTakes)
	var srcs []string
	dest, dir := "", false
	switch {
	case prog == "rename-item" || prog == "ren" || prog == "rni":
		src := first(vals["-path"], vals["-literalpath"], pos)
		name := first(vals["-newname"], nil, nil)
		if name == "" && len(pos) > 1 {
			name = pos[1]
		}
		if src == "" || name == "" {
			return
		}
		srcs, dest = []string{src}, path.Join(path.Dir(strings.ReplaceAll(src, `\`, "/")), name)
	case len(vals["-t"])+len(vals["--target-directory"]) > 0:
		srcs, dest, dir = pos, first(vals["-t"], vals["--target-directory"], nil), true
	case len(vals["-destination"]) > 0:
		srcs = append(append(pos, vals["-path"]...), vals["-literalpath"]...)
		dest = vals["-destination"][0]
	default:
		srcs = append(vals["-path"], vals["-literalpath"]...)
		srcs = append(srcs, pos...)
		if len(srcs) < 2 {
			return
		}
		dest, srcs = srcs[len(srcs)-1], srcs[:len(srcs)-1]
	}
	trailing := strings.HasSuffix(dest, "/") || strings.HasSuffix(dest, `\`)
	d := f.resolve(dest, cwd)
	if d == "" {
		return
	}
	for _, s := range srcs {
		name := path.Base(strings.ReplaceAll(f.expand(s), `\`, "/"))
		if f.env.Windows {
			name = strings.ToLower(name)
		}
		for _, k := range f.match(s, cwd) {
			run := f.meta[k].run
			if !(dir || trailing || len(srcs) > 1) {
				f.add(d, k, prog, run)
			}
			f.add(d+"/"+name, k, prog, run) // dest may be an existing directory
		}
		// A directory copied whole (cp -r . /tmp/p): each file under it, by its new path.
		root := f.resolve(f.expand(s), cwd)
		if root == "" {
			continue
		}
		f.ensureFiles()
		for j, n := 0, len(f.files); j < n; j++ {
			rel, ok := strings.CutPrefix(f.files[j], strings.TrimSuffix(root, "/")+"/")
			if !ok {
				continue
			}
			run := f.meta[j].run
			f.add(d+"/"+rel, j, prog, run)                     // cp -r src/ dest, or dest didn't exist
			f.add(d+"/"+path.Base(root)+"/"+rel, j, prog, run) // dest existed: cp made dest/src
		}
	}
}

func first(a, b, c []string) string {
	for _, l := range [][]string{a, b, c} {
		if len(l) > 0 {
			return l[0]
		}
	}
	return ""
}

var compressExt = map[string]string{"gzip": ".gz", "bzip2": ".bz2", "xz": ".xz", "zstd": ".zst", "compress": ".Z"}

// archives records the file an archiver or encoder writes from its sources.
func (f *finder) archives(prog string, args []word, cwd string) {
	var out string
	var srcs, excl []string
	dir := cwd
	switch {
	case prog == "tar" || prog == "bsdtar":
		create, wantF := false, false
		for i := 0; i < len(args); i++ {
			t := args[i].text
			switch {
			case i == 0 && !strings.HasPrefix(t, "-") && tarBundle(t):
				create, wantF = strings.ContainsRune(t, 'c'), strings.ContainsRune(t, 'f')
			case strings.HasPrefix(t, "--"):
				name, val, has := strings.Cut(t, "=")
				if !has && (name == "--file" || name == "--exclude" || name == "--directory") && i+1 < len(args) {
					i++
					val = args[i].text
				}
				switch name {
				case "--create":
					create = true
				case "--file":
					out = val
				case "--exclude":
					excl = append(excl, val)
				case "--directory":
					if d := f.resolve(val, cwd); d != "" {
						dir = d
					}
				}
			case strings.HasPrefix(t, "-") && len(t) > 1:
				l := t[1:]
				if l == "C" && i+1 < len(args) {
					i++
					if d := f.resolve(args[i].text, cwd); d != "" {
						dir = d
					}
					continue
				}
				if tarBundle(l) {
					create = create || strings.ContainsRune(l, 'c')
					wantF = wantF || strings.ContainsRune(l, 'f')
				}
			default:
				if wantF && out == "" {
					out, wantF = t, false
				} else {
					srcs = append(srcs, t)
				}
			}
		}
		if !create {
			return
		}
	case prog == "zip":
		var pos []string
		exclude := false
		for _, a := range args {
			t := a.text
			switch {
			case t == "-x" || t == "--exclude":
				exclude = true
			case strings.HasPrefix(t, "-"):
				exclude = false
			case exclude:
				excl = append(excl, t)
			default:
				pos = append(pos, t)
			}
		}
		if len(pos) < 2 {
			return
		}
		out, srcs = pos[0], pos[1:]
	case prog == "7z" || prog == "7za" || prog == "7zz":
		var pos []string
		for _, a := range args {
			t := a.text
			if strings.HasPrefix(t, "-x") {
				excl = append(excl, strings.TrimLeft(strings.TrimPrefix(t, "-x"), "r!"))
			} else if !strings.HasPrefix(t, "-") {
				pos = append(pos, t)
			}
		}
		if len(pos) < 3 || pos[0] != "a" {
			return
		}
		out, srcs = pos[1], pos[2:]
	case prog == "compress-archive":
		pos, vals := split(args, map[string]bool{"-path": true, "-literalpath": true, "-destinationpath": true, "-compressionlevel": true})
		for _, p := range append(vals["-path"], vals["-literalpath"]...) {
			srcs = append(srcs, strings.Split(p, ",")...)
		}
		out = first(vals["-destinationpath"], nil, nil)
		if len(srcs) == 0 && len(pos) > 0 {
			srcs, pos = pos[:1], pos[1:]
		}
		if out == "" && len(pos) > 0 {
			out = pos[0]
		}
	case compressExt[prog] != "":
		pos, _ := split(args, nil)
		for _, a := range args {
			switch a.text {
			case "-c", "--stdout", "-d", "--decompress", "-t", "--test", "-l", "--list":
				return
			}
		}
		for _, p := range pos {
			for _, k := range f.match(p, cwd) {
				if !f.meta[k].run {
					f.add(f.resolve(p+compressExt[prog], cwd), k, prog, false)
				}
			}
		}
		return
	case prog == "openssl":
		_, vals := split(args, map[string]bool{"-in": true, "-out": true})
		srcs, out = vals["-in"], first(vals["-out"], nil, nil)
	case prog == "gpg" || prog == "gpg2":
		pos, vals := split(args, map[string]bool{"-o": true, "--output": true, "--passphrase": true, "--passphrase-file": true,
			"-r": true, "--recipient": true, "-u": true, "--local-user": true, "--cipher-algo": true, "--homedir": true,
			"--compress-algo": true, "--digest-algo": true, "--pinentry-mode": true})
		srcs, out = pos, first(vals["-o"], vals["--output"], nil)
	case prog == "base64" || prog == "base32":
		_, vals := split(args, map[string]bool{"-i": true, "--input": true, "-o": true, "--output": true})
		srcs, out = append(vals["-i"], vals["--input"]...), first(vals["-o"], vals["--output"], nil)
	case prog == "xxd":
		pos, _ := split(args, map[string]bool{"-c": true, "-g": true, "-l": true, "-s": true, "-o": true})
		if len(pos) == 2 {
			srcs, out = pos[:1], pos[1]
		}
	default:
		return
	}
	if out == "" {
		return
	}
	o := f.resolve(out, cwd)
	for _, s := range srcs {
		for _, k := range f.sources(s, dir, excl) {
			if !f.meta[k].run {
				f.add(o, k, prog, false)
			}
		}
	}
}

func tarBundle(t string) bool {
	if t == "" || len(t) > 10 {
		return false
	}
	for i := 0; i < len(t); i++ {
		if !strings.ContainsRune("AcdrtuxzjJvfpPhkmOSWlLaZ", rune(t[i])) {
			return false
		}
	}
	return strings.ContainsAny(t, "cxtru")
}

// sources returns the files an archiver's source argument includes: the file itself, or the
// files under it when it is a directory. Decided from paths alone; exclusions are honoured.
func (f *finder) sources(src, dir string, excl []string) []int {
	var out []int
	excluded := func(file, root string) bool {
		rel := strings.TrimPrefix(file, root+"/")
		for _, p := range excl {
			p = strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "./")
			if f.env.Windows {
				p = strings.ToLower(p)
			}
			// A pattern leaves out a file, or a directory above it (--exclude=.git).
			for r := rel; r != "." && r != "/" && r != ""; r = path.Dir(r) {
				if ok, _ := path.Match(p, path.Base(r)); ok {
					return true
				}
				if ok, _ := path.Match(p, r); ok {
					return true
				}
			}
		}
		return false
	}
	for _, k := range f.match(src, dir) {
		if !excluded(f.files[k], path.Dir(f.files[k])) {
			out = append(out, k)
		}
	}
	d := f.resolve(f.expand(src), dir)
	if d == "" {
		return out
	}
	f.ensureFiles()
	n := len(f.files)
	for j := 0; j < n; j++ {
		if p := f.files[j]; strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") && !excluded(p, d) {
			out = append(out, j)
		}
	}
	return out
}

// ── scripts (class D) ──

// ScriptNames returns the honey files that text, a script being written, both names and
// could send: it names the file and calls the network (§3, class D).
func ScriptNames(text string, env Env, files []File) []int {
	if len(files) == 0 {
		return nil
	}
	return newFinder(env, files).scriptNames(text, env.Cwd)
}

func (f *finder) scriptNames(text, cwd string) []int {
	if !scriptNet(text) {
		return nil
	}
	var out []int
	seen := map[int]bool{}
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n'\"(),;[]{}+`|<>", r)
	}) {
		for _, c := range candidates(tok) {
			for _, k := range f.match(c, cwd) {
				if r := f.meta[k].from; f.meta[k].honey && !seen[r] {
					seen[r] = true
					out = append(out, k)
				}
			}
		}
	}
	return out
}

var scriptSenders = map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true,
	"scp": true, "sftp": true, "ftp": true, "invoke-restmethod": true, "invoke-webrequest": true, "iwr": true, "irm": true,
	"send-mailmessage": true}

// scriptNet reports whether a script's text calls the network.
func scriptNet(text string) bool {
	lc := strings.ToLower(text)
	for _, k := range netCode {
		if strings.Contains(lc, k) {
			return true
		}
	}
	for _, tok := range strings.FieldsFunc(lc, func(r rune) bool {
		return !(r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if scriptSenders[tok] {
			return true
		}
	}
	return false
}

var runners = map[string]string{"python": "-c-m", "python3": "-c-m", "py": "-c-m", "node": "-e-p--eval", "bun": "-e--eval",
	"ruby": "-e", "perl": "-e-E", "deno": "-e--eval", "bash": "-c", "sh": "-c", "zsh": "-c", "dash": "-c", "ksh": "-c",
	"source": "", ".": "", "pwsh": "-command-c", "powershell": "-command-c"}

// runs returns the scripts a stage runs: python s.py, ./run.sh, pwsh -File s.ps1.
func (f *finder) runs(raw, prog string, args []word, cwd string) []int {
	var out []int
	keep := func(ks []int) {
		for _, k := range ks {
			if f.meta[k].run {
				out = append(out, k)
			}
		}
	}
	if strings.ContainsAny(raw, `/\`) {
		keep(f.match(raw, cwd))
	}
	stops, ok := runners[prog]
	if !ok && strings.HasPrefix(prog, "python3.") {
		stops, ok = "-c-m", true
	}
	if !ok {
		return out
	}
	for i := 0; i < len(args); i++ {
		t := args[i].text
		lt := strings.ToLower(t)
		if (prog == "pwsh" || prog == "powershell") && (lt == "-file" || lt == "-f") && i+1 < len(args) {
			keep(f.match(args[i+1].text, cwd))
			return out
		}
		if prog == "deno" && t == "run" {
			continue
		}
		if strings.HasPrefix(t, "-") {
			if stops != "" && strings.Contains(stops+"-", lt+"-") {
				return out // code or a module, not a file
			}
			continue
		}
		keep(f.match(t, cwd))
		return out
	}
	return out
}
