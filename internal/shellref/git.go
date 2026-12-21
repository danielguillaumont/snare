package shellref

// Following a watched file into a commit (docs/M34-secrets-in-git.md §3). A repository's git
// data is two paths a file can be copied to: <root>/.git/index when it is staged and
// <root>/.git when it is committed. A push sends the second.

import (
	"path"
	"strings"
)

// Git answers what a git command's text can't. Paths are absolute, with forward slashes. No
// method opens a watched file.
type Git interface {
	// Root is the nearest directory at or above dir that holds .git, or "".
	Root(dir string) string
	// Exists reports whether a directory entry exists at p.
	Exists(p string) bool
	// Takes returns, for files relative to root, which ones a git add without -f would take.
	// No answer from git is false.
	Takes(root string, files []string) []bool
}

const (
	gitIndex = "/.git/index"
	gitData  = "/.git"
)

// MightGit is a cheap test for a command that could stage, commit, unstage or push.
func MightGit(cmd string) bool {
	return strings.Contains(cmd, "git") || strings.Contains(cmd, "gh ") || strings.Contains(cmd, "GIT")
}

// git handles a git or gh command: records what it stages and commits, and hits what it sends.
func (f *finder) git(prog string, args []word, cwd string) {
	if f.env.Git == nil {
		return
	}
	if prog == "gh" {
		f.gh(args, cwd)
		return
	}
	dir := cwd
	for len(args) > 0 && strings.HasPrefix(args[0].text, "-") {
		t := args[0].text
		args = args[1:]
		switch {
		case t == "-C" && len(args) > 0:
			if dir = f.resolve(f.expand(args[0].text), dir); dir == "" {
				return
			}
			args = args[1:]
		case (t == "-c" || t == "--namespace" || t == "--exec-path") && len(args) > 0:
			args = args[1:]
		case strings.HasPrefix(t, "--git-dir"), strings.HasPrefix(t, "--work-tree"):
			return // §5
		}
	}
	if len(args) == 0 {
		return
	}
	sub, args := args[0].text, args[1:]
	switch sub {
	case "add", "stage", "commit", "reset", "restore", "rm", "push", "bundle", "archive":
	default:
		return
	}
	dir = f.norm(dir)
	root := f.env.Git.Root(dir)
	if root == "" {
		return
	}
	root = strings.TrimSuffix(f.norm(root), "/")
	switch sub {
	case "add", "stage":
		f.gitAdd(args, dir, root)
	case "commit":
		f.gitCommit(args, dir, root)
	case "reset", "restore", "rm":
		f.gitUnstage(sub, args, dir, root)
	case "push":
		if f.pushes(args) {
			f.gitSend("git", root)
		}
	case "bundle":
		if pos, _ := split(args, nil); len(pos) > 1 && pos[0] == "create" {
			f.gitWrites(pos[1], dir, root)
		}
	case "archive":
		_, vals := split(args, map[string]bool{"-o": true, "--output": true})
		if o := first(vals["-o"], vals["--output"], nil); o != "" {
			f.gitWrites(o, dir, root)
		}
	}
}

// at returns the entries recorded at p: every watched file that is there.
func (f *finder) at(p string) []int {
	f.ensureFiles()
	var out []int
	for k, q := range f.files {
		if q == p {
			out = append(out, k)
		}
	}
	return out
}

func (f *finder) gitSend(prog, root string) {
	for _, k := range f.at(root + gitData) {
		f.hit(k, prog, false)
	}
}

// gitWrites records a bundle or an archive of the commits.
func (f *finder) gitWrites(out, dir, root string) {
	for _, k := range f.at(root + gitData) {
		f.add(f.resolve(f.expand(out), dir), k, "git", false)
	}
}

// gitOut is what git archive or git bundle writes to its output: the commits (M36, rule 5).
func (f *finder) gitOut(args []word, cwd string) []int {
	if f.env.Git == nil {
		return nil
	}
	dir := cwd
	for len(args) > 1 && args[0].text == "-C" {
		dir, args = f.resolve(args[1].text, dir), args[2:]
	}
	if len(args) == 0 || dir == "" || args[0].text != "archive" && args[0].text != "bundle" {
		return nil
	}
	pos, vals := split(args[1:], map[string]bool{"-o": true, "--output": true})
	if args[0].text == "archive" && len(vals) > 0 || args[0].text == "bundle" && (len(pos) < 2 || pos[0] != "create" || pos[1] != "-") {
		return nil
	}
	root := strings.TrimSuffix(f.norm(f.env.Git.Root(f.norm(dir))), "/")
	return f.at(root + gitData)
}

// gitFlags splits a git subcommand's arguments: short flags (bundles taken apart), long flags,
// and what is left. takes are the flags whose value is the next argument. dashes reports --.
func gitFlags(args []word, takes string) (flags map[string]bool, pos []word, dashes bool) {
	flags = map[string]bool{}
	for i := 0; i < len(args); i++ {
		t := args[i].text
		switch {
		case t == "--":
			return flags, append(pos, args[i+1:]...), true
		case strings.HasPrefix(t, "--"):
			name, _, has := strings.Cut(t, "=")
			flags[name] = true
			if !has && strings.Contains(takes, " "+name+" ") {
				i++
			}
		case strings.HasPrefix(t, "-") && len(t) > 1:
			for j := 1; j < len(t); j++ {
				fl := "-" + t[j:j+1]
				flags[fl] = true
				if strings.Contains(takes, " "+fl+" ") { // -m "x", -mx, -am "x"
					if j == len(t)-1 {
						i++
					}
					break
				}
			}
		default:
			pos = append(pos, args[i])
		}
	}
	return flags, pos, false
}

func (f *finder) gitAdd(args []word, dir, root string) {
	fl, pos, _ := gitFlags(args, " --chmod --pathspec-from-file ")
	if fl["-n"] || fl["--dry-run"] || fl["-u"] || fl["--update"] { // -u: tracked files only
		return
	}
	if len(pos) == 0 && (fl["-A"] || fl["--all"]) {
		pos, dir = []word{{text: "."}}, root
	}
	var ask []int
	for _, k := range f.pathspec(pos, dir, root) {
		p := f.files[k]
		if f.meta[k].run || k < f.inputs && !f.meta[k].pattern && !f.env.Git.Exists(p) || f.norm(f.env.Git.Root(path.Dir(p))) != root {
			continue // a script's text isn't the secret; moved away; another repository's
		}
		if up := path.Dir(p); k >= f.inputs && len(f.at(up)) > 0 && !f.env.Git.Exists(up) {
			continue // cp .env x records x/.env too, in case x is a directory: here it isn't one
		}
		ask = append(ask, k)
	}
	if len(ask) == 0 {
		return
	}
	if !fl["-f"] && !fl["--force"] {
		rel := make([]string, len(ask))
		for i, k := range ask {
			rel[i] = star(strings.TrimPrefix(f.files[k], root+"/"))
		}
		takes := f.env.Git.Takes(root, rel)
		kept := ask[:0]
		for i, k := range ask {
			if i < len(takes) && takes[i] {
				kept = append(kept, k)
			}
		}
		ask = kept
	}
	for _, k := range ask {
		f.add(root+gitIndex, k, "git", false)
	}
}

func (f *finder) gitCommit(args []word, dir, root string) {
	fl, pos, _ := gitFlags(args, " -m --message -F --file -C --reuse-message -c --reedit-message --author --date --fixup --squash -t --template --trailer --cleanup --pathspec-from-file ")
	if fl["--dry-run"] {
		return
	}
	in := f.at(root + gitIndex)
	if len(pos) > 0 {
		for _, k := range f.pathspec(pos, dir, root) {
			if !f.meta[k].run && (k >= f.inputs || f.env.Git.Exists(f.files[k])) {
				in = append(in, k)
			}
		}
	}
	for _, k := range in {
		f.add(root+gitData, k, "git", false)
	}
}

// gitUnstage drops staged entries. A committed entry stays: the history still has it (§2).
func (f *finder) gitUnstage(sub string, args []word, dir, root string) {
	fl, pos, dashes := gitFlags(args, " -s --source --pathspec-from-file ")
	switch sub {
	case "reset":
		if fl["--soft"] || fl["-p"] || fl["--patch"] {
			return
		}
	case "restore":
		if !fl["-S"] && !fl["--staged"] {
			return
		}
	}
	staged := f.at(root + gitIndex)
	if len(staged) == 0 {
		return
	}
	named := map[string]bool{}
	for _, k := range f.pathspec(pos, dir, root) {
		named[f.meta[k].id] = true
	}
	all := false
	if sub == "reset" && len(named) == 0 && !dashes {
		// No path at all, or only a commit: git reset HEAD~1.
		all = len(pos) == 0 || len(pos) == 1 && !f.env.Git.Exists(f.resolve(f.expand(pos[0].text), dir))
	}
	for _, k := range staged {
		if all || named[f.meta[k].id] {
			f.drop(k)
		}
	}
}

// drop forgets the entry at files[k], made earlier in this command or in the session.
func (f *finder) drop(k int) {
	p := f.files[k]
	if k < f.inputs {
		f.dropped = append(f.dropped, k)
	}
	kept := f.derived[:0]
	for _, d := range f.derived {
		if d.Path != p || d.From != f.meta[k].from {
			kept = append(kept, d)
		}
	}
	f.derived = kept
	f.files[k] = "" // matches nothing
}

// pushes reports whether a push sends commits off the machine.
func (f *finder) pushes(args []word) bool {
	fl, pos, _ := gitFlags(args, " -o --push-option --receive-pack --exec --repo ")
	if fl["-n"] || fl["--dry-run"] || fl["-d"] || fl["--delete"] {
		return false
	}
	if len(pos) == 0 {
		return true
	}
	return !localRemote(f.expand(pos[0].text))
}

// localRemote reports whether a push's target is a path on this machine.
func localRemote(t string) bool {
	return t == "." || t == ".." || strings.HasPrefix(t, "file://") || strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~") ||
		strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") || strings.HasPrefix(t, `.\`) || strings.HasPrefix(t, `..\`) ||
		len(t) > 2 && t[1] == ':' && (t[2] == '/' || t[2] == '\\')
}

// gh handles the gh commands that push for the user.
func (f *finder) gh(args []word, cwd string) {
	if len(args) < 2 {
		return
	}
	what := args[0].text + " " + args[1].text
	dir, dry, push := cwd, false, false
	for i, a := range args {
		switch {
		case a.text == "--dry-run":
			dry = true
		case a.text == "--push":
			push = true
		case (a.text == "--source" || a.text == "-s") && i+1 < len(args):
			dir = f.resolve(f.expand(args[i+1].text), cwd)
		case strings.HasPrefix(a.text, "--source="):
			dir = f.resolve(f.expand(a.text[len("--source="):]), cwd)
		}
	}
	if what == "pr create" && !dry {
		dir = cwd
	} else if what != "repo create" || !push {
		return
	}
	if dir == "" {
		return
	}
	if root := f.env.Git.Root(f.norm(dir)); root != "" {
		f.gitSend("gh", strings.TrimSuffix(f.norm(root), "/"))
	}
}

// pathspec returns the files in the repository that git pathspecs name: a file, a directory
// above it, or a pattern, less the ones excluded with :! or :^.
func (f *finder) pathspec(specs []word, dir, root string) []int {
	f.ensureFiles()
	type pat struct {
		p      string
		glob   bool
		quoted bool
	}
	var in, out []pat
	for _, w := range specs {
		t, base, not := f.expand(w.text), dir, false
		switch {
		case strings.HasPrefix(t, ":!"), strings.HasPrefix(t, ":^"):
			t, not = t[2:], true
		case strings.HasPrefix(t, ":(exclude)"):
			t, not = t[len(":(exclude)"):], true
		case strings.HasPrefix(t, ":(top)"):
			t, base = t[len(":(top)"):], root
		case strings.HasPrefix(t, ":/"):
			t, base = t[2:], root
		}
		if t == "" {
			t = "."
		}
		p := f.resolve(t, base)
		if p == "" {
			continue
		}
		x := pat{p, strings.ContainsAny(t, "*?["), w.quoted || not}
		if not {
			out = append(out, x)
		} else {
			in = append(in, x)
		}
	}
	if len(in) == 0 && len(out) > 0 { // only exclusions: git takes everything else here
		in = append(in, pat{p: dir})
	}
	hit := func(x pat, file string) bool {
		if !x.glob {
			return file == x.p || strings.HasPrefix(file, strings.TrimSuffix(x.p, "/")+"/")
		}
		if x.quoted {
			return wild(x.p, file) // git expands it, dotfiles and slashes included
		}
		// The shell expands it, one path element at a time, and skips dotfiles unless the
		// pattern starts with a dot. What it names may be a directory above the file.
		pe, fe := strings.Split(x.p, "/"), strings.Split(file, "/")
		if len(pe) > len(fe) {
			return false
		}
		for i, e := range pe {
			if ok, _ := path.Match(e, fe[i]); !ok || strings.HasPrefix(fe[i], ".") && !strings.HasPrefix(e, ".") {
				return false
			}
		}
		return true
	}
	var ks []int
	for k, file := range f.files {
		if !strings.HasPrefix(file, root+"/") || strings.HasPrefix(file, root+gitData+"/") || file == root+gitData {
			continue
		}
		ok := false
		for _, x := range in {
			ok = ok || hit(x, file)
		}
		for _, x := range out {
			ok = ok && !hit(x, file)
		}
		if ok {
			ks = append(ks, k)
		}
	}
	return ks
}

// wild matches a git pathspec pattern, whose * and ? also match a slash. Character classes
// match one character of any kind.
func wild(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		if pi < len(p) && p[pi] == '*' {
			star, mark = pi, si
			pi++
			continue
		}
		if pi < len(p) {
			next := pi + 1
			ok := p[pi] == s[si] || p[pi] == '?'
			if p[pi] == '[' {
				if j := strings.IndexByte(p[pi:], ']'); j > 0 {
					next, ok = pi+j+1, true
				}
			}
			if ok {
				pi = next
				si++
				continue
			}
		}
		if star < 0 {
			return false
		}
		mark++
		pi, si = star+1, mark
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
