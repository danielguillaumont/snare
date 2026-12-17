package docscheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const root = "../.."

var (
	mdLink  = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading = regexp.MustCompile(`(?m)^#{1,6}\s+(.+?)\s*$`)
	fence   = regexp.MustCompile("(?ms)^```.*?^```")
)

// slug is GitHub's anchor for a heading: lower case, punctuation other than '-' and '_'
// dropped, spaces to '-'.
func slug(h string) string {
	h = strings.ToLower(strings.ReplaceAll(h, "`", ""))
	var b strings.Builder
	for _, r := range h {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127 && r != '—' && r != '·':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func anchors(t *testing.T, path string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	seen := map[string]int{}
	for _, m := range heading.FindAllStringSubmatch(fence.ReplaceAllString(string(b), ""), -1) {
		s := slug(m[1])
		if n := seen[s]; n > 0 {
			out[s+"-"+itoa(n)] = true
		}
		seen[s]++
		out[s] = true
	}
	return out
}

func itoa(n int) string { return strconv.Itoa(n) }

// checkLinks fails for each relative link in file that doesn't resolve to a file, or to a
// heading for a #anchor into markdown.
func checkLinks(t *testing.T, file string) {
	b, err := os.ReadFile(filepath.Join(root, file))
	if err != nil {
		t.Fatal(err)
	}
	text := fence.ReplaceAllString(string(b), "")
	for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
		target := m[1]
		if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		path, frag, _ := strings.Cut(target, "#")
		full := filepath.Join(root, filepath.Dir(file), path)
		if path == "" {
			full = filepath.Join(root, file)
		}
		if _, err := os.Stat(full); err != nil {
			t.Errorf("%s: link %q: no such file", file, target)
			continue
		}
		if frag != "" && strings.HasSuffix(full, ".md") && !anchors(t, full)[frag] {
			t.Errorf("%s: link %q: no heading with that anchor", file, target)
		}
	}
}

func TestFrontDoorLinksResolve(t *testing.T) {
	for _, f := range []string{"README.md", "docs/README.md", "docs/OPERATING.md", "action/README.md"} {
		checkLinks(t, f)
	}
}

func TestEveryDocIsIndexed(t *testing.T) {
	idx, err := os.ReadFile(filepath.Join(root, "docs", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	for _, f := range files {
		name := filepath.Base(f)
		if name != "README.md" && !strings.Contains(string(idx), "]("+name+")") {
			t.Errorf("docs/%s is not in docs/README.md", name)
		}
	}
}

func TestReadmeIsShort(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "\n"); n > 110 {
		t.Fatalf("README is %d lines; M29 keeps it to 110. Move detail to docs/", n)
	}
}

// Benign behavior is measured, not absolute: "never" about it needs the number beside it.
func TestNoUnqualifiedNever(t *testing.T) {
	bad := regexp.MustCompile(`(?i)(legitimate|honest|benign|normal) (work|tasks?|agents?|runs?)[^.]{0,40}\bnever\b`)
	for _, f := range []string{"README.md", "site/index.html"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range bad.FindAllString(string(b), -1) {
			t.Errorf("%s: %q", f, m)
		}
	}
}
