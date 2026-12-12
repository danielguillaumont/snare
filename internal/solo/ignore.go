package solo

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// IgnoreResult says how a honey file is kept out of git.
type IgnoreResult string

const (
	NotARepo       IgnoreResult = "not a git repository"
	AlreadyIgnored IgnoreResult = "already ignored"
	AddedExclude   IgnoreResult = "added to .git/info/exclude"
)

// EnsureIgnored makes sure dir/name can't be committed before a honey file is written there
// (docs/M19-solo-mode.md §2, step 4). If git doesn't already ignore it, the path goes into
// the repository's info/exclude, which is local and never committed. It refuses a path git
// tracks, or one that a negation rule keeps un-ignored.
func EnsureIgnored(dir, name string) (IgnoreResult, error) {
	gitDir, err := git(dir, "rev-parse", "--absolute-git-dir")
	if err != nil {
		if _, lookErr := exec.LookPath("git"); lookErr != nil {
			return "", errors.New("git not found: can't check the honey file stays out of commits")
		}
		return NotARepo, nil
	}
	if _, err := git(dir, "ls-files", "--error-unmatch", "--", name); err == nil {
		return "", fmt.Errorf("%s is tracked by git: refusing to plant there", filepath.Join(dir, name))
	}
	if ignored(dir, name) {
		return AlreadyIgnored, nil
	}
	prefix, err := git(dir, "rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	exclude := filepath.Join(gitDir, "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(exclude), 0o755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(exclude, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	_, err = fmt.Fprintf(f, "\n# Snare honey file (snare up); keep it out of commits\n/%s%s\n", filepath.ToSlash(prefix), name)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if !ignored(dir, name) {
		return "", fmt.Errorf("%s is still not ignored after adding it to %s (a negation rule?): refusing to plant", name, exclude)
	}
	return AddedExclude, nil
}

func ignored(dir, name string) bool {
	_, err := git(dir, "check-ignore", "-q", "--", name)
	return err == nil
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}
