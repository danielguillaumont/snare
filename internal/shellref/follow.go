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
	// Pattern marks a derived path remembered with * for a piece only the shell knew (M36 §2.2).
	Pattern bool
	// List marks a file that holds names of watched files, not their contents (M37 §2): an
	// archiver reading its list from it takes them, and sending it sends nothing.
	List bool
	// Made marks a file an earlier command made from a watched one: a lookup can find it.
	Made bool
	// Names is, for a List, the path of the watched file it names; it is among the files.
	Names string
}

// Derived is a file a command makes from one of the files passed to Analyze.
type Derived struct {
	Path string // absolute and normalized, as Analyze compares paths; a * is an unknown piece
	From int    // index into the files passed to Analyze
	Via  string // the program that made it: cp, tar, base64, script, …
	Run  bool
	List bool // a list of names (M37)
}

// Result is what Analyze found.
type Result struct {
	Hits    []Hit
	Derived []Derived
	Dropped []int // files passed to Analyze that the command removed: unstaged entries
}

type fileMeta struct {
	from    int // the input file this one comes from (itself for an input)
	via     string
	run     bool
	honey   bool
	id      string
	pattern bool
	list    bool
	made    bool   // made by a command: this one, or an earlier one
	alt     int    // copies that are one file in one of two places share an alt, from 1 (M40)
	prefix  string // a pattern's text before its first *: most paths fail on it
}

func newFinder(env Env, files []File) *finder {
	f := &finder{env: env, raw: make([]string, len(files)), meta: make([]fileMeta, len(files)),
		bases: make(map[string]bool, len(files)), seen: map[int]bool{}, inputs: len(files)}
	for i, x := range files {
		f.raw[i] = x.Path
		f.meta[i] = fileMeta{from: i, run: x.Run, honey: x.Honey, id: x.ID, pattern: x.Pattern, list: x.List, made: x.Made || x.Pattern}
		if x.List {
			for j, y := range files {
				if y.Path == x.Names && !y.List {
					f.meta[i].from = j
					break
				}
			}
		}
		if x.Pattern {
			pre, _, _ := strings.Cut(f.norm(x.Path), "*")
			f.meta[i].prefix = pre
		}
		b := f.base(x.Path)
		if x.Pattern {
			f.pats, b = true, longestPiece(b)
		}
		f.bases[b] = true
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
var deriveHints = []string{"tar", "zip", "7z", "compress-archive", "cp ", "mv ", "copy", "move", "rsync", "ditto", "find ", "ls", "clean", "echo", "printf", "cat "}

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
	if m.run && !ran || m.list {
		return
	}
	if f.seen[m.from] {
		return
	}
	f.seen[m.from] = true
	h := Hit{File: m.from, Program: prog, Via: m.via}
	if m.via != "" {
		h.Path = star(f.raw[k])
	}
	f.hits = append(f.hits, h)
}

// add records that the command makes p (absolute, normalized) from file k.
func (f *finder) add(p string, k int, via string, run bool) int {
	return f.addAs(p, k, via, run, false)
}

// addAs is add, for a list of names when list is set.
func (f *finder) addAs(p string, k int, via string, run, list bool) int {
	list = list || f.meta[k].list // a copy of a list is a list
	if p == "" || isNull(p) {
		return -1
	}
	pattern := false
	if strings.Contains(p, lookupMark) { // named by a lookup: kept by its pattern (M39 rule 2)
		p = strings.ReplaceAll(p, lookupMark, "")
		if strings.Contains(p, "**") || strings.ContainsAny(p, "?[") {
			return -1
		}
		pattern = true
	}
	f.ensureFiles()
	root := f.meta[k].from
	for j, q := range f.files {
		if q == p && f.meta[j].from == root && f.meta[j].list == list {
			return j
		}
	}
	f.raw = append(f.raw, p)
	f.files = append(f.files, p)
	f.bases[f.base(p)] = true
	f.meta = append(f.meta, fileMeta{from: root, via: via, run: run, honey: f.meta[k].honey, id: f.meta[k].id, list: list, made: true, pattern: pattern})
	if pattern {
		pre, _, _ := strings.Cut(p, "*")
		f.meta[len(f.meta)-1].prefix = pre
	}
	f.derived = append(f.derived, Derived{Path: p, From: root, Via: via, Run: run, List: list})
	return len(f.files) - 1
}

func isNull(p string) bool {
	p = strings.ToLower(p)
	return p == "/dev/null" || p == "nul" || p == "$null" || p == "/dev/stdout" || p == "/dev/stderr"
}

// newAlt starts a group of copies that are one file in one of two places.
func (f *finder) newAlt() int {
	f.alts++
	return f.alts
}

func (f *finder) setAlt(j, alt int) {
	if j >= f.inputs && f.meta[j].alt == 0 {
		f.meta[j].alt = alt
	}
}

// removes is rm or unlink (M40 rule 2): it forgets the copies it deletes, and the other place each
// may have landed. A copy from an earlier call goes only when its exact path is named; a watched
// file never does.
func (f *finder) removes(args []word, cwd string) {
	recursive, opts := false, true
	f.ensureFiles()
	for _, a := range args {
		t := a.text
		if opts && t == "--" {
			opts = false
			continue
		}
		if opts && strings.HasPrefix(t, "-") && len(t) > 1 {
			recursive = recursive || t == "--recursive" || !strings.HasPrefix(t, "--") && strings.ContainsAny(t, "rR")
			continue
		}
		p := strings.TrimSuffix(f.resolve(t, cwd), "/")
		if p == "" {
			continue
		}
		glob := strings.ContainsAny(p, "*?[")
		for j, w := range f.files {
			if w == "" || !f.meta[j].made {
				continue
			}
			named := w == p || glob && globNames(p, w, false)
			if j >= f.inputs && !named && recursive {
				named = strings.HasPrefix(w, p+"/") || glob && globNames(p, w, true)
			}
			if j < f.inputs && !named && !glob {
				// The other place an earlier copy may have landed: cp .env D kept D and D/.env. A
				// plain rm of D means D was a file, so D/.env was never made.
				named = path.Dir(w) == p
			}
			if !named || j < f.inputs && f.meta[j].pattern {
				continue
			}
			f.drop(j)
			if alt := f.meta[j].alt; alt != 0 {
				for i := range f.files {
					if f.meta[i].alt == alt && f.files[i] != "" {
						f.drop(i)
					}
				}
			}
		}
	}
}

// globNames reports whether the glob p names the path w, or with under, a folder above it.
func globNames(p, w string, under bool) bool {
	p = strings.ReplaceAll(p, "[!", "[^") // the shell's negation, in Go's spelling
	for {
		if ok, _ := path.Match(p, w); ok {
			return true
		}
		if !under {
			return false
		}
		i := strings.LastIndexByte(w, '/')
		if i <= 0 {
			return false
		}
		w = w[:i]
	}
}

// remembered are the derived files a later command can name: a path with an unknown piece only
// if the rest is distinctive (docs/M36-archive-misses.md §2.2).
func (f *finder) remembered() []Derived {
	kept := f.derived[:0]
	for _, d := range f.derived {
		if hasHole(d.Path) || strings.Contains(d.Path, "*") {
			if !distinctive(d.Path) {
				continue
			}
			d.Path = star(d.Path)
		}
		kept = append(kept, d)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// ── variables (class C) ──

// assign records a stage that only sets variables to literal values (f=.env; export F=x;
// PowerShell $f = "x") and reports whether the stage was nothing else.
func (f *finder) assign(words []word, cwd string) bool {
	if len(words) == 0 {
		return false
	}
	if len(words) >= 3 && strings.HasPrefix(words[0].text, "$") && words[1].text == "=" && !strings.Contains(words[0].text, ":") {
		if len(words) == 3 {
			f.setVar(words[0].text[1:], f.fill(words[2], cwd, words[0].text[1:]))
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
		// Set by a command: its output is an unknown piece, unless the text says (M36 §2.2).
		name := w.text[:i]
		f.setVar(name, f.fill(w, cwd, name)[i+1:])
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
	if !strings.Contains(t, "$") {
		return t
	}
	var b strings.Builder
	for i := 0; i < len(t); {
		if t[i] != '$' {
			b.WriteByte(t[i])
			i++
			continue
		}
		if i+1 < len(t) && t[i+1] == '$' { // $$: the shell's process number
			b.WriteString(hole("$"))
			i += 2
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
		if !ok && strings.EqualFold(name, "PWD") && f.cwd != "" {
			v, ok = f.cwd, true
		}
		if n, def, has := strings.Cut(name, ":-"); !ok && has && isName(n) { // ${TMPDIR:-/tmp}
			if v, ok = f.vars[n]; !ok {
				v, ok = def, true
			}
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
func (f *finder) derive(prog string, args []word, pl []stage, i int, cwd string) {
	st, up := pl[i], pl[:i]
	// What flows into the stage on stdin.
	inflow := func() []int {
		var in []int
		if st.stdin != nil {
			in = append(in, f.match(st.stdin.text, cwd)...)
		}
		for j := range up {
			in = append(in, f.emits(pl, j, cwd)...)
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
	if st.out != nil && via != "" {
		d := f.resolve(st.out.text, cwd)
		content := f.emits(pl, i, cwd)
		if readers[prog] {
			content = append(content, inflow()...)
		}
		for _, k := range content {
			if !f.meta[k].run && !f.meta[k].list {
				f.add(d, k, via, false)
			}
		}
		for _, l := range f.lists(pl[:i+1], cwd, st.stdin) { // a list of files, kept as one (M37 rule 1)
			f.addAs(d, l.k, via, false, true)
		}
		script(st.out.text)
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
		f.archives(prog, args, up, cwd, st.stdin)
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
	excl := append(vals["--exclude"], vals["-exclude"]...) // rsync --exclude, Copy-Item -Exclude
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
			alt := f.newAlt()
			if !(dir || trailing || len(srcs) > 1) {
				f.setAlt(f.add(d, k, prog, run), alt)
			}
			f.setAlt(f.add(d+"/"+name, k, prog, run), alt) // dest may be an existing directory
		}
		// A directory copied whole (cp -r . /tmp/p): each file under it, by its new path.
		root := f.resolve(f.expand(s), cwd)
		if root == "" {
			continue
		}
		f.ensureFiles()
		for j, n := 0, len(f.files); j < n; j++ {
			rel, ok := strings.CutPrefix(f.files[j], strings.TrimSuffix(root, "/")+"/")
			if !ok || f.excluded(f.files[j], root, cwd, excl) {
				continue
			}
			run, alt := f.meta[j].run, f.newAlt()
			f.setAlt(f.add(d+"/"+rel, j, prog, run), alt)                     // cp -r src/ dest, or dest didn't exist
			f.setAlt(f.add(d+"/"+path.Base(root)+"/"+rel, j, prog, run), alt) // dest existed: cp made dest/src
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
func (f *finder) archives(prog string, args []word, up []stage, cwd string, in *word) {
	if compressExt[prog] != "" {
		f.compress(prog, args, cwd)
		return
	}
	prog, args = underXargs(prog, args)
	a, ok := f.archiveArgs(prog, args, cwd)
	if !ok || a.out == "" || a.out == "-" {
		return
	}
	o := f.resolve(a.out, cwd)
	for _, k := range f.archiveTakes(a, up, cwd, in) {
		f.add(o, k, prog, false)
	}
}

// archived returns what an archiver writes to its output, and whether prog is one that
// creates an archive: `tar czf - . | curl -T -` (docs/M36-archive-misses.md §2, rule 5).
func (f *finder) archived(prog string, args []word, up []stage, cwd string, in *word) ([]int, bool) {
	prog, args = underXargs(prog, args)
	switch prog {
	case "git":
		return f.gitOut(args, cwd), true
	case "tar", "bsdtar", "zip":
	default:
		return nil, false
	}
	a, ok := f.archiveArgs(prog, args, cwd)
	if !ok {
		return nil, false
	}
	if a.out != "-" && (a.out != "" || prog == "zip") {
		return nil, true // to a file: only names are printed
	}
	return f.archiveTakes(a, up, cwd, in), true
}

// underXargs is the archiver xargs runs, or the command unchanged.
func underXargs(prog string, args []word) (string, []word) {
	if prog != "xargs" {
		return prog, args
	}
	for i := 0; i < len(args); i++ {
		switch t := args[i].text; {
		case (t == "-a" || t == "--arg-file") && i+1 < len(args):
			i++
			return underXargsFrom(args[i].text, args[i+1:])
		case strings.HasPrefix(t, "--arg-file="):
			return underXargsFrom(t[len("--arg-file="):], args[i+1:])
		case t == "-n" || t == "-L" || t == "-P" || t == "-I" || t == "-d" || t == "-s" || t == "-E":
			i++
		case strings.HasPrefix(t, "-"):
		default:
			if p := progName(t); p == "tar" || p == "bsdtar" {
				return p, append([]word{{text: "--files-from=-"}}, bundled(args[i+1:])...)
			} else if p == "zip" {
				return p, append([]word{{text: "-@"}}, args[i+1:]...)
			}
			return prog, args
		}
	}
	return prog, args
}

// underXargsFrom is xargs -a FILE: the archiver reads its list from FILE.
func underXargsFrom(file string, rest []word) (string, []word) {
	p, args := underXargs("xargs", rest)
	switch p {
	case "tar", "bsdtar":
		return p, append([]word{{text: "--files-from=" + file}}, args[1:]...)
	case "zip":
		return p, args // zip -@ reads stdin, not FILE: not followed
	}
	return "xargs", rest
}

// bundled gives tar's first argument its dash (czf), so that another can go before it.
func bundled(args []word) []word {
	if len(args) == 0 || strings.HasPrefix(args[0].text, "-") || !tarBundle(args[0].text) {
		return args
	}
	return append([]word{{text: "-" + args[0].text}}, args[1:]...)
}

// archiveTakes returns the watched files an archive holds.
func (f *finder) archiveTakes(a archive, up []stage, cwd string, in *word) []int {
	var out []int
	for _, s := range a.srcs {
		out = append(out, f.sources(s, a.dir, a.excl)...)
	}
	if a.list || len(a.listFiles) > 0 {
		var ls []listed
		if a.list {
			ls = f.lists(up, cwd, in)
		}
		for _, lf := range a.listFiles {
			ls = append(ls, f.listFile(lf, cwd)...)
		}
		for _, l := range ls {
			if !f.excluded(f.files[l.k], cwd, cwd, a.excl) {
				out = append(out, l.k)
			}
		}
	}
	kept := out[:0]
	for _, k := range out {
		if !f.meta[k].run && !f.meta[k].list { // a list file holds names
			kept = append(kept, k)
		}
	}
	return kept
}

// archive is an archiver's command line: what it writes, and what it takes.
type archive struct {
	out        string // "-" or "": its output
	srcs, excl []string
	dir        string   // where srcs are looked up
	list       bool     // and the files named on its input
	listFiles  []string // and in these files (M37 rule 1)
}

func (f *finder) compress(prog string, args []word, cwd string) {
	for _, a := range args {
		switch a.text {
		case "-c", "--stdout", "-d", "--decompress", "-t", "--test", "-l", "--list":
			return
		}
	}
	pos, _ := split(args, nil)
	for _, p := range pos {
		for _, k := range f.match(p, cwd) {
			if !f.meta[k].run {
				f.add(f.resolve(p+compressExt[prog], cwd), k, prog, false)
			}
		}
	}
}

// archiveArgs reads the command line of a program that packs or encodes files, or reports
// false when it does something else.
func (f *finder) archiveArgs(prog string, args []word, cwd string) (archive, bool) {
	var out string
	var srcs, excl []string
	dir, list := cwd, false
	var listFiles []string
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
				if !has && (name == "--file" || name == "--exclude" || name == "--directory" || name == "--files-from") && i+1 < len(args) {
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
				case "--files-from":
					if val == "-" {
						list = true
					} else {
						listFiles = append(listFiles, val)
					}
				case "--directory":
					if d := f.resolve(val, cwd); d != "" { // a run-time folder too (M39 rule 1)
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
				if l == "T" && i+1 < len(args) {
					i++
					if args[i].text == "-" {
						list = true
					} else {
						listFiles = append(listFiles, args[i].text)
					}
					continue
				}
				if l == "T-" {
					list = true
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
			return archive{}, false
		}
	case prog == "zip":
		var pos []string
		exclude := false
		for _, a := range args {
			t := a.text
			switch {
			case t == "-x" || t == "--exclude":
				exclude = true
			case t == "-@":
				list, exclude = true, false
			case strings.HasPrefix(t, "-") && t != "-":
				exclude = false
			case exclude:
				excl = append(excl, t)
			default:
				pos = append(pos, t)
			}
		}
		if len(pos) < 2 && (!list || len(pos) == 0) {
			return archive{}, false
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
			return archive{}, false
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
		return archive{}, false
	}
	return archive{out: out, srcs: srcs, excl: excl, dir: dir, list: list, listFiles: listFiles}, true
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

// excluded reports whether an exclusion leaves a file out. A pattern may be written from the
// directory being archived (.env) or from where the archiver runs (app/.env), and matches a
// file, a directory above it (.git), or the end of a path.
func (f *finder) excluded(file, root, dir string, excl []string) bool {
	for _, p := range excl {
		p = star(unknowns(f.expand(p)))
		p = strings.TrimSuffix(strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "./"), "/")
		if f.env.Windows {
			p = strings.ToLower(p)
		}
		if p == "" {
			continue
		}
		for _, from := range []string{root, f.norm(dir)} {
			rel, ok := strings.CutPrefix(file, strings.TrimSuffix(from, "/")+"/")
			if !ok {
				continue
			}
			for r := rel; r != "." && r != "/" && r != ""; r = path.Dir(r) {
				for s, more := r, true; more; _, s, more = strings.Cut(s, "/") {
					if wild(p, s) {
						return true
					}
				}
			}
		}
	}
	return false
}

// sources returns the files an archiver's source argument includes: the file itself, or the
// files under it when it is a directory. Decided from paths alone; exclusions are honoured.
func (f *finder) sources(src, dir string, excl []string) []int {
	var out []int
	for _, k := range f.match(src, dir) {
		if !f.excluded(f.files[k], path.Dir(f.files[k]), dir, excl) {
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
		if p := f.files[j]; strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") && !f.excluded(p, d, dir, excl) {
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
