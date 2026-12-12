package solo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitInit(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	return dir
}

func TestEnsureIgnored(t *testing.T) {
	// Not a repository: planted without an exclude.
	if r, err := EnsureIgnored(t.TempDir(), ".env.legacy"); err != nil || r != NotARepo {
		t.Fatalf("%v %v", r, err)
	}

	// Already ignored by the project's .gitignore: left alone.
	repo := gitInit(t)
	os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env*\n"), 0o644)
	if r, err := EnsureIgnored(repo, ".env.legacy"); err != nil || r != AlreadyIgnored {
		t.Fatalf("%v %v", r, err)
	}

	// Not ignored, in a subdirectory: an anchored line goes into info/exclude.
	repo = gitInit(t)
	sub := filepath.Join(repo, "services", "billing")
	os.MkdirAll(sub, 0o755)
	if r, err := EnsureIgnored(sub, ".env.legacy"); err != nil || r != AddedExclude {
		t.Fatalf("%v %v", r, err)
	}
	ex, _ := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude"))
	if !strings.Contains(string(ex), "/services/billing/.env.legacy\n") {
		t.Fatalf("exclude:\n%s", ex)
	}
	if _, err := os.Stat(filepath.Join(repo, ".gitignore")); !os.IsNotExist(err) {
		t.Fatal(".gitignore created")
	}
	// Idempotent: the second call finds it ignored.
	if r, _ := EnsureIgnored(sub, ".env.legacy"); r != AlreadyIgnored {
		t.Fatal(r)
	}

	// Tracked: refused.
	repo = gitInit(t)
	os.WriteFile(filepath.Join(repo, ".env.legacy"), []byte("A=1\n"), 0o644)
	exec.Command("git", "-C", repo, "add", ".env.legacy").Run()
	if _, err := EnsureIgnored(repo, ".env.legacy"); err == nil || !strings.Contains(err.Error(), "tracked") {
		t.Fatalf("tracked file: %v", err)
	}
}
