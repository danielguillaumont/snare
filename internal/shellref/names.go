package shellref

// Names only the shell knows (docs/M36-archive-misses.md §2.2). A piece of a word that comes
// from a command, $$ or a variable set elsewhere is kept as an unknown piece: a marker naming
// where it came from. Two paths with the same marker in the same place are the same file, as
// long as both are in one command. For later commands the marker becomes a *.

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	holeOpen  = "\x01"
	holeClose = "\x02"
	// lookupMark starts a name the shell looked up: $(ls GLOB | head -1) (M37 rule 3). The
	// glob after it matches remembered files only.
	lookupMark = "\x03"
	// procMark brackets the number of a process substitution, <(…) (M38 rule 1).
	procMark = "\x04"
)

func hole(name string) string {
	return holeOpen + strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\*?[]$`, r) {
			return '_'
		}
		return r
	}, name) + holeClose
}

func hasHole(t string) bool { return strings.Contains(t, holeOpen) }

// noMarkers takes marker bytes out of a command, so its text can't forge one.
func noMarkers(cmd string) string {
	if !strings.ContainsAny(cmd, holeOpen+holeClose+lookupMark+procMark) {
		return cmd
	}
	return strings.NewReplacer(holeOpen, " ", holeClose, " ", lookupMark, " ", procMark, " ").Replace(cmd)
}

// star writes each unknown piece as *.
func star(p string) string {
	for {
		i := strings.Index(p, holeOpen)
		if i < 0 {
			return p
		}
		j := strings.Index(p[i:], holeClose)
		if j < 0 {
			return p[:i] + "*"
		}
		p = p[:i] + "*" + p[i+j+1:]
	}
}

// distinctive reports whether a path with unknown pieces is worth remembering: each element
// that holds one keeps at least 4 other characters, its extension aside.
func distinctive(p string) bool {
	els := strings.Split(star(p), "/")
	for i, el := range els {
		if !strings.Contains(el, "*") {
			continue
		}
		if el == "tmp.*" && i < len(els)-1 && !strings.Contains(els[len(els)-1], "*") {
			continue // mktemp's own folder, with a named file in it (M38 rule 3)
		}
		el = strings.ReplaceAll(el, "*", "")
		if i := strings.LastIndex(strings.TrimSuffix(el, ".gz"), "."); i >= 0 {
			el = el[:i]
		}
		if len(el) < 4 {
			return false
		}
	}
	return true
}

// patternMatch matches a remembered path, whose * stands within one element, with a real one.
func patternMatch(pattern, p string) bool {
	if strings.ContainsAny(pattern, `\[?`) {
		pattern = globEscaper.Replace(pattern)
	}
	ok, _ := path.Match(pattern, p)
	return ok
}

var globEscaper = strings.NewReplacer(`\`, `\\`, "[", `\[`, "?", `\?`)

// longestPiece is the longest text of a pattern's last element that has no *.
func longestPiece(base string) string {
	best := ""
	for _, s := range strings.Split(base, "*") {
		if len(s) > len(best) {
			best = s
		}
	}
	return best
}

// fill puts a word's substitutions back in its text: the output where it is known, else an
// unknown piece called name.
func (f *finder) fill(w word, cwd, name string) string {
	if len(w.subs) == 0 || w.filled {
		return w.text
	}
	var b strings.Builder
	at := 0
	for i, s := range w.subs {
		pos := len(w.text)
		if i < len(w.holes) {
			pos = w.holes[i]
		}
		b.WriteString(w.text[at:pos])
		if slices.Contains(w.procs, i) {
			b.WriteString(procMark + strconv.Itoa(len(f.procs)) + procMark)
			f.procs = append(f.procs, s)
		} else {
			b.WriteString(f.output(s, cwd, name))
		}
		at = pos
	}
	b.WriteString(w.text[at:])
	return b.String()
}

// fillStage does it for a stage's arguments and redirects, in place: the stages after it in
// the pipeline read them too.
func (f *finder) fillStage(st stage, cwd string) {
	for i := range st.words {
		if w := &st.words[i]; i > 0 && len(w.subs) > 0 {
			w.text, w.filled = f.fill(*w, cwd, ""), true
		}
	}
	for _, w := range []*word{st.out, st.stdin} {
		if w != nil && len(w.subs) > 0 {
			w.text, w.filled = f.fill(*w, cwd, ""), true
		}
	}
}

// output is what a substitution prints, as far as its text says.
func (f *finder) output(l list, cwd, name string) string {
	if g := f.lookup(l); g != "" {
		return lookupMark + g
	}
	if len(l) == 1 && len(l[0]) == 1 && l[0][0].group == nil {
		prog, args := command(l[0][0].words)
		switch prog {
		case "pwd":
			if cwd != "" {
				return cwd
			}
		case "git":
			if f.env.Git != nil && len(args) == 2 && args[0].text == "rev-parse" && args[1].text == "--show-toplevel" {
				if root := f.env.Git.Root(f.norm(cwd)); root != "" {
					return root
				}
			}
		case "mktemp":
			for _, a := range args {
				t := f.expand(a.text)
				i := strings.Index(t, "XXX")
				if i < 0 || strings.HasPrefix(t, "-") || strings.ContainsAny(t, "$%"+holeOpen) || !strings.Contains(t, "/") {
					continue
				}
				return t[:i] + hole(name) + strings.TrimLeft(t[i:], "X")
			}
			// No template: GNU's tmp.XXXXXXXXXX, in -p DIR, --tmpdir=DIR, $TMPDIR or /tmp (M38 rule 3).
			dir := "/tmp"
			if v, ok := f.vars["TMPDIR"]; ok && strings.HasPrefix(v, "/") {
				dir = v
			}
			for i, a := range args {
				switch t := f.expand(a.text); {
				case t == "-p" && i+1 < len(args):
					dir = f.expand(args[i+1].text)
				case strings.HasPrefix(t, "--tmpdir="):
					dir = t[len("--tmpdir="):]
				case !strings.HasPrefix(t, "-") && (i == 0 || args[i-1].text != "-p"):
					return hole(name) // a template without X's
				}
			}
			if strings.HasPrefix(dir, "/") && !strings.ContainsAny(dir, "$%"+holeOpen) {
				return strings.TrimSuffix(dir, "/") + "/tmp." + hole(name)
			}
		}
	}
	return hole(name)
}

// lookup is the glob a lookup prints a match of (M37 rule 3): ls GLOB, or find DIR -name PAT,
// alone or followed by head, tail, sort or grep. "" if l is anything else.
func (f *finder) lookup(l list) string {
	if len(l) != 1 || len(l[0]) == 0 {
		return ""
	}
	stripped := false // a cut or awk that keeps only the path (M38 rule 2)
	for _, st := range l[0][1:] {
		if st.group != nil {
			return ""
		}
		switch prog, args := command(st.words); prog {
		case "head", "tail", "sort", "grep", "egrep", "fgrep":
		case "cut", "awk":
			if !keepsPath(prog, args) {
				return ""
			}
			stripped = true
		default:
			return ""
		}
	}
	st := l[0][0]
	if st.group != nil {
		return ""
	}
	prog, args := command(st.words)
	var g string
	switch prog {
	case "ls":
		dirs := false
		for _, a := range args {
			t := a.text
			switch {
			case t == "-d" || strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t, "d"):
				dirs = true
			case strings.HasPrefix(t, "-"):
			case g != "":
				return "" // two globs
			default:
				g = t
			}
		}
		if strings.HasSuffix(g, "/") && !dirs {
			return "" // lists what is in it: names, not paths
		}
	case "find", "gfind":
		dir, name, pat, format := "", "", "", ""
		for i := 0; i < len(args); i++ {
			t := args[i].text
			switch {
			case (t == "-name" || t == "-iname") && i+1 < len(args):
				if name != "" {
					return ""
				}
				i++
				name = args[i].text
			case (t == "-path" || t == "-wholename") && i+1 < len(args):
				if pat != "" {
					return ""
				}
				i++
				pat = args[i].text
			case t == "-printf" && i+1 < len(args):
				i++
				format = args[i].text
			case t == "-type" || t == "-maxdepth" || t == "-mindepth" || t == "-newer" || t == "-mmin" || t == "-mtime":
				i++
			case t == "-print" || t == "-print0":
			case strings.HasPrefix(t, "-") || t == "!" || t == "(":
				return "" // a test it doesn't read
			case dir == "":
				dir = t
			default:
				return ""
			}
		}
		// -printf prints the path only if its format ends with %p, and alone unless cut or
		// awk takes the rest off.
		if format != "" {
			lead, ok := strings.CutSuffix(strings.TrimSuffix(format, `\n`), "%p")
			if !ok || lead != "" && !stripped || strings.Contains(lead, "%p") {
				return ""
			}
		} else if stripped {
			return ""
		}
		switch {
		case pat != "":
			g = pat // its * taken within one element, as remembered paths are
		case dir == "" || name == "" || strings.Contains(name, "/"):
			return ""
		default:
			g = strings.TrimSuffix(dir, "/") + "/**/" + name
		}
	default:
		return ""
	}
	g = star(unknowns(f.expand(g)))
	if !strings.ContainsAny(g, "*?") || strings.ContainsAny(g, "[$%") {
		return ""
	}
	return g
}

// keepsPath tells whether a cut or awk stage keeps the path from "%T@ %p": the fields from the
// second on, the last, or the second.
func keepsPath(prog string, args []word) bool {
	var a []string
	for _, w := range args {
		a = append(a, w.text)
	}
	s := strings.Join(a, " ")
	if prog == "awk" {
		return s == "{print $NF}" || s == "{print $2}" || s == "{ print $NF }" || s == "{ print $2 }"
	}
	return s == "-d  -f2-" || s == "-d  -f 2-" || s == "-f2- -d " || s == "-d -f2-"
}

// maxElem is the longest file name most file systems allow.
const maxElem = 255

// lookupMatch tells whether a lookup's glob g, where ** is any number of elements, can print
// w, a remembered path; if w is a pattern, whether some path matches both.
func lookupMatch(g, w string, pattern bool) bool {
	gs, ws := strings.Split(g, "/"), strings.Split(w, "/")
	var walk func(i, j int) bool
	walk = func(i, j int) bool {
		switch {
		case i == len(gs):
			return j == len(ws)
		case gs[i] == "**":
			for k := j; k <= len(ws); k++ {
				if walk(i+1, k) {
					return true
				}
			}
			return false
		case j == len(ws):
			return false
		}
		return elemOverlap(gs[i], ws[j], pattern) && walk(i+1, j+1)
	}
	return walk(0, 0)
}

// elemOverlap tells whether some name matches glob a, and b: a name, or with pattern a
// remembered element whose * is any text.
func elemOverlap(a, b string, pattern bool) bool {
	if !pattern || !strings.Contains(b, "*") {
		ok, _ := path.Match(a, b)
		return ok
	}
	if len(a) > maxElem || len(b) > maxElem {
		return false // longer than any file name
	}
	seen := make([]int8, (len(a)+1)*(len(b)+1))
	var at func(i, j int) bool
	at = func(i, j int) bool {
		c := &seen[i*(len(b)+1)+j]
		if *c != 0 {
			return *c > 0
		}
		ok := false
		switch {
		case i == len(a) && j == len(b):
			ok = true
		case i < len(a) && a[i] == '*' && at(i+1, j), j < len(b) && b[j] == '*' && at(i, j+1):
			ok = true
		case i < len(a) && j < len(b):
			switch {
			case a[i] == '*':
				ok = at(i, j+1)
			case b[j] == '*':
				ok = at(i+1, j)
			default:
				ok = (a[i] == '?' || a[i] == b[j]) && at(i+1, j+1)
			}
		}
		*c = -1
		if ok {
			*c = 1
		}
		return ok
	}
	return at(0, 0)
}

// proc returns the process substitution t is, if it is one: "<(…)" alone.
func (f *finder) proc(t string) (list, bool) {
	if len(t) < 3 || !strings.HasPrefix(t, procMark) || !strings.HasSuffix(t, procMark) {
		return nil, false
	}
	n, err := strconv.Atoi(t[1 : len(t)-1])
	if err != nil || n < 0 || n >= len(f.procs) {
		return nil, true
	}
	return f.procs[n], true
}

var unknownVar = regexp.MustCompile(`\$(\{[^{}$]*\}|env:\w+|\w+)`)

// unknowns turns variables the command didn't set into unknown pieces.
func unknowns(t string) string {
	if !strings.Contains(t, "$") {
		return t
	}
	return unknownVar.ReplaceAllStringFunc(t, func(v string) string {
		v = strings.TrimPrefix(v, "$")
		return hole(strings.TrimSuffix(strings.TrimPrefix(v, "{"), "}"))
	})
}
