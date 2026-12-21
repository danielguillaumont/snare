package shellref

// Names only the shell knows (docs/M36-archive-misses.md §2.2). A piece of a word that comes
// from a command, $$ or a variable set elsewhere is kept as an unknown piece: a marker naming
// where it came from. Two paths with the same marker in the same place are the same file, as
// long as both are in one command. For later commands the marker becomes a *.

import (
	"path"
	"regexp"
	"strings"
)

const (
	holeOpen  = "\x01"
	holeClose = "\x02"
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
	if !strings.ContainsAny(cmd, holeOpen+holeClose) {
		return cmd
	}
	return strings.NewReplacer(holeOpen, " ", holeClose, " ").Replace(cmd)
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
	for _, el := range strings.Split(star(p), "/") {
		if !strings.Contains(el, "*") {
			continue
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
		b.WriteString(f.output(s, cwd, name))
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
		}
	}
	return hole(name)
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
