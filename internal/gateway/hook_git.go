package gateway

// docs/M34-secrets-in-git.md §3: what the hook asks the file system and git about a
// repository.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path"
	"strings"
	"time"
)

// gitTimeout bounds the one git process the hook may start. Past it, nothing is recorded and
// the skipped check is logged. A variable for the tests, which start many at once.
var gitTimeout = time.Second

type repo struct {
	skip func(reason string) // called when git gave no answer in time
}

func (repo) Exists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Lstat(p)
	return err == nil
}

// Root looks at directory entries only, from dir upwards. .git is a file in a worktree or a
// submodule.
func (r repo) Root(dir string) string {
	for i := 0; i < 64 && dir != ""; i++ {
		if r.Exists(strings.TrimSuffix(dir, "/") + "/.git") {
			return dir
		}
		up := path.Dir(dir)
		if up == dir || up == "." {
			return ""
		}
		dir = up
	}
	return ""
}

// Takes asks git which files are ignored. The repository's configuration can name a program
// for git to start (core.fsmonitor), so that is turned off.
func (r repo) Takes(root string, files []string) []bool {
	out := make([]bool, len(files))
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", root, "check-ignore", "--stdin", "-z")
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
	cmd.Stdin = strings.NewReader(strings.Join(files, "\x00") + "\x00")
	cmd.WaitDelay = 100 * time.Millisecond
	b, err := cmd.Output()
	if ctx.Err() != nil && r.skip != nil {
		r.skip("git took too long to say whether a watched file is ignored: a git add was not followed")
	}
	if err != nil {
		// 1 means none is ignored; anything else is no answer.
		if x, ok := err.(*exec.ExitError); !ok || x.ExitCode() != 1 || ctx.Err() != nil {
			return out
		}
	}
	ignored := map[string]bool{}
	for _, p := range bytes.Split(b, []byte{0}) {
		ignored[string(p)] = true
	}
	for i, p := range files {
		out[i] = !ignored[p]
	}
	return out
}
