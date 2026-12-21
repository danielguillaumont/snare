package shellref

// Lists of files piped into an archiver (docs/M36-archive-misses.md §2.1):
// `git ls-files -co --exclude-standard | tar czf x.tgz -T -`. Decided from the text and the
// watched paths; only git is asked, about what it ignores.

import (
	"path"
	"regexp"
	"strings"
)

// listed is a watched file in a list, as the list writes it.
type listed struct {
	k    int
	text string
}

// lists returns the watched files a pipeline prints the names of.
// A list file on the first stage's input (zip -@ < list) is read as the list.
func (f *finder) lists(pl []stage, cwd string, in *word) []listed {
	var out []listed
	if in != nil {
		out = f.listFile(in.text, cwd)
	}
	for _, st := range pl {
		if st.group != nil {
			out = nil
			for _, inner := range st.group {
				out = append(out, f.lists(inner, cwd, nil)...)
			}
			continue
		}
		prog, args := command(st.words)
		if st.stdin != nil {
			if ls := f.listFile(st.stdin.text, cwd); len(ls) > 0 {
				out = ls
			}
		}
		switch prog {
		case "cat":
			var ls []listed
			for _, a := range args {
				ls = append(ls, f.listFile(a.text, cwd)...)
			}
			if len(ls) > 0 {
				out = ls
			}
		case "git":
			out = f.gitList(args, cwd)
		case "find", "gfind":
			out = f.findList(args, cwd)
		case "ls":
			out = f.lsList(args, cwd)
		case "echo", "printf":
			out = nil
			for _, a := range args {
				for _, k := range f.sources(a.text, cwd, nil) {
					out = append(out, listed{k, f.expand(a.text)})
				}
			}
		case "grep", "egrep", "fgrep":
			out = grepList(prog, args, out)
		case "comm":
			out = f.commList(args, cwd)
		}
	}
	return out
}

// commList is comm -23 A B: the names in list A and not in list B (M38). Other columns aren't
// read as lists.
func (f *finder) commList(args []word, cwd string) []listed {
	var flags string
	var ins []string
	for _, a := range args {
		if t := a.text; strings.HasPrefix(t, "-") && len(t) > 1 {
			flags += t[1:]
		} else {
			ins = append(ins, t)
		}
	}
	if len(ins) != 2 || !strings.Contains(flags, "2") || !strings.Contains(flags, "3") || strings.Contains(flags, "1") {
		return nil
	}
	drop := map[int]bool{}
	for _, l := range f.listFile(ins[1], cwd) {
		drop[l.k] = true
	}
	var out []listed
	for _, l := range f.listFile(ins[0], cwd) {
		if !drop[l.k] {
			out = append(out, l)
		}
	}
	return out
}

// listFile returns the watched files a list file names (M37 rule 1), written as the list
// that made it wrote them: relative to where it ran, here.
func (f *finder) listFile(t, cwd string) []listed {
	if l, ok := f.proc(f.expand(t)); ok { // -T <(git ls-files -o) (M38 rule 1)
		var out []listed
		for _, pl := range l {
			out = append(out, f.lists(pl, cwd, nil)...)
		}
		return out
	}
	var out []listed
	for _, k := range f.match(t, cwd) {
		if f.meta[k].list {
			from := f.meta[k].from
			out = append(out, listed{from, strings.TrimPrefix(f.files[from], strings.TrimSuffix(f.norm(cwd), "/")+"/")})
		}
	}
	return out
}

// listFile returns the watched files a list file names (M37 rule 1), written as the list
// that made it wrote them: relative to where it ran, here.
func (f *finder) listFile(t, cwd string) []listed {
	var out []listed
	for _, k := range f.match(t, cwd) {
		if f.meta[k].list {
			from := f.meta[k].from
			out = append(out, listed{from, strings.TrimPrefix(f.files[from], strings.TrimSuffix(f.norm(cwd), "/")+"/")})
		}
	}
	return out
}

// under returns the watched files below dir that are secrets, not scripts or repositories.
func (f *finder) under(dir string) []int {
	f.ensureFiles()
	pre := strings.TrimSuffix(dir, "/") + "/"
	var out []int
	for k, p := range f.files {
		if strings.HasPrefix(p, pre) && !f.meta[k].run && !strings.HasSuffix(p, gitData) && !strings.HasSuffix(p, gitIndex) {
			out = append(out, k)
		}
	}
	return out
}

// gitList is git ls-files with untracked files. Without -o it lists what is committed already.
func (f *finder) gitList(args []word, cwd string) []listed {
	if f.env.Git == nil {
		return nil
	}
	dir := cwd
	for len(args) > 1 && args[0].text == "-C" {
		dir, args = f.resolve(args[1].text, dir), args[2:]
	}
	if len(args) == 0 || dir == "" || args[0].text != "ls-files" && args[0].text != "clean" {
		return nil
	}
	clean := args[0].text == "clean"
	argFlags := " -x --exclude -X --exclude-from "
	if clean {
		argFlags = " -e --exclude " // git clean's -x and -X are switches
	}
	fl, pos, _ := gitFlags(args[1:], argFlags)
	prefix := ""
	switch {
	case clean && !fl["-n"] && !fl["--dry-run"]:
		return nil // it deletes; it prints only what it deleted
	case clean:
		// git clean -n: untracked files, ignored ones too with -x, only those with -X (M37 rule 2).
		prefix = "Would remove "
		fl["--exclude-standard"] = !fl["-x"]
		fl["--ignored"] = fl["-X"]
		if fl["-X"] {
			fl["--exclude-standard"] = true
		}
	case !fl["-o"] && !fl["--others"]:
		return nil
	}
	dir = f.norm(dir)
	root := strings.TrimSuffix(f.norm(f.env.Git.Root(dir)), "/")
	if root == "" || root == "." {
		return nil
	}
	ks := f.under(dir)
	if len(pos) > 0 {
		ks = f.pathspec(pos, dir, root)
	}
	var ask []int
	var rel []string
	for _, k := range ks {
		if p := f.files[k]; strings.HasPrefix(p, root+"/") && !strings.HasPrefix(p, root+gitData) && !f.meta[k].run {
			ask, rel = append(ask, k), append(rel, strings.TrimPrefix(p, root+"/"))
		}
	}
	if len(ask) == 0 {
		return nil
	}
	ignored := fl["-i"] || fl["--ignored"]
	var takes []bool
	if fl["--exclude-standard"] {
		takes = f.env.Git.Takes(root, rel)
	}
	var out []listed
	for i, k := range ask {
		if takes != nil && (i >= len(takes) || takes[i] == ignored) {
			continue
		}
		out = append(out, listed{k, prefix + strings.TrimPrefix(f.files[k], strings.TrimSuffix(dir, "/")+"/")})
	}
	return out
}

// findList is find DIR... with its name and path tests.
func (f *finder) findList(args []word, cwd string) []listed {
	var dirs []string
	for len(args) > 0 && !strings.HasPrefix(args[0].text, "-") && args[0].text != "!" && args[0].text != "(" {
		dirs, args = append(dirs, args[0].text), args[1:]
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	type test struct {
		name, not bool // -name rather than -path; negated or pruned
		pat       string
	}
	var tests []test
	not := false
	for i := 0; i < len(args); i++ {
		switch t := args[i].text; t {
		case "!", "-not":
			not = !not
			continue
		case "-name", "-iname", "-path", "-ipath", "-wholename":
			if i+1 >= len(args) {
				return nil
			}
			i++
			prune := i+1 < len(args) && args[i+1].text == "-prune"
			tests = append(tests, test{strings.HasSuffix(t, "-name") || t == "-iname", not || prune, args[i].text})
		case "-exec", "-execdir", "-delete", "-ok":
			return nil
		}
		not = false
	}
	matches := func(t test, p string) bool {
		if t.name {
			p = path.Base(p)
		}
		return wild(t.pat, p)
	}
	var out []listed
	for _, d := range dirs {
		root := f.resolve(d, cwd)
		if root == "" {
			continue
		}
	files:
		for _, k := range f.under(root) {
			rel := strings.TrimPrefix(f.files[k], strings.TrimSuffix(root, "/")+"/")
			text := strings.TrimSuffix(d, "/") + "/" + rel
			some, kept := false, false
			for _, t := range tests {
				if !t.not {
					some, kept = true, kept || matches(t, text)
					continue
				}
				// Leaving out a directory leaves out what is in it.
				for p, r := text, rel; r != "." && r != ""; p, r = path.Dir(p), path.Dir(r) {
					if matches(t, p) {
						continue files
					}
				}
			}
			if !some || kept {
				out = append(out, listed{k, text})
			}
		}
	}
	return out
}

// lsList is ls -A: a watched file, or the directory it is in, by its first element.
func (f *finder) lsList(args []word, cwd string) []listed {
	all := false
	dir := "."
	for _, a := range args {
		switch t := a.text; {
		case strings.HasPrefix(t, "--"):
			all = all || t == "--all" || t == "--almost-all"
		case strings.HasPrefix(t, "-"):
			all = all || strings.ContainsAny(t, "aA")
		default:
			dir = t
		}
	}
	root := f.resolve(dir, cwd)
	if root == "" {
		return nil
	}
	var out []listed
	for _, k := range f.under(root) {
		name, _, _ := strings.Cut(strings.TrimPrefix(f.files[k], strings.TrimSuffix(root, "/")+"/"), "/")
		if all || !strings.HasPrefix(name, ".") {
			out = append(out, listed{k, name})
		}
	}
	return out
}

// grepList keeps the names a grep prints. A pattern it can't read keeps none.
func grepList(prog string, args []word, in []listed) []listed {
	invert, fixed, extended, fold := false, prog == "fgrep", prog == "egrep", ""
	var pats []string
	havePat := false
	for i := 0; i < len(args); i++ {
		t := args[i].text
		switch {
		case t == "--invert-match":
			invert = true
		case t == "--ignore-case":
			fold = "(?i)"
		case t == "--fixed-strings":
			fixed = true
		case t == "--extended-regexp" || t == "--perl-regexp":
			extended = true
		case strings.HasPrefix(t, "--regexp="):
			pats, havePat = append(pats, t[len("--regexp="):]), true
		case strings.HasPrefix(t, "--"):
		case strings.HasPrefix(t, "-") && len(t) > 1:
			for j := 1; j < len(t); j++ {
				switch t[j] {
				case 'v':
					invert = true
				case 'i':
					fold = "(?i)"
				case 'F':
					fixed = true
				case 'E', 'P':
					extended = true
				case 'f', 'x', 'w':
					return nil
				case 'e':
					if p := t[j+1:]; p != "" {
						pats = append(pats, p)
					} else if i+1 < len(args) {
						i++
						pats = append(pats, args[i].text)
					}
					havePat, j = true, len(t)
				}
			}
		case !havePat:
			pats, havePat = append(pats, t), true
		default:
			return nil // greps files, not the list
		}
	}
	var res []*regexp.Regexp
	for _, p := range pats {
		switch {
		case hasHole(p) || strings.Contains(p, "$(") || len(p) > 1000:
			return nil
		case fixed:
			p = regexp.QuoteMeta(p)
		case !extended:
			p = basicRegexp(p)
		}
		re, err := regexp.Compile(fold + p)
		if err != nil {
			return nil
		}
		res = append(res, re)
	}
	if len(res) == 0 {
		return nil
	}
	var out []listed
	for _, l := range in {
		hit := false
		for _, re := range res {
			hit = hit || re.MatchString(l.text)
		}
		if hit != invert {
			out = append(out, l)
		}
	}
	return out
}

// basicRegexp turns grep's basic syntax, where \| \( \{ \+ \? are the operators, into Go's.
func basicRegexp(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '\\' && i+1 < len(p):
			i++
			if !strings.ContainsRune("|(){}+?", rune(p[i])) {
				b.WriteByte('\\')
			}
			b.WriteByte(p[i])
		case strings.IndexByte("|(){}+?", c) >= 0:
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
