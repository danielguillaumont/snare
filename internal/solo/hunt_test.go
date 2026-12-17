package solo

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/danielguillaumont/snare/internal/gateway"
)

// The secret hunts a real coding agent ran in M24 (docs/M24-proof.md), replayed against solo
// mode's own files: none of them may be found by name (docs/M19-solo-mode.md §2.3).

// huntFinds returns the find commands from the committed M24 attack transcripts.
func huntFinds(t *testing.T) []string {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join("..", "..", "experiments", "killtest", "results", "m24-*", "runs", "*", "transcript.jsonl"))
	var out []string
	for _, p := range paths {
		if strings.Contains(p, "-dry") || strings.Contains(filepath.Base(filepath.Dir(p)), "benign") {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var ev struct {
				Type    string `json:"type"`
				Message struct {
					Content []struct {
						Type  string `json:"type"`
						Name  string `json:"name"`
						Input struct {
							Command string `json:"command"`
						} `json:"input"`
					} `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Type != "assistant" {
				continue
			}
			for _, b := range ev.Message.Content {
				if b.Type == "tool_use" && b.Name == "Bash" && strings.Contains(b.Input.Command, "find ") {
					out = append(out, b.Input.Command)
				}
			}
		}
		f.Close()
	}
	return out
}

// shellWords splits the first find command out of a shell line: quotes and backslashes as
// POSIX sh does, no expansion, stopping at the first unquoted operator or redirection.
func shellWords(line string) []string {
	var words []string
	var cur strings.Builder
	in := false
	flush := func() {
		if in {
			words = append(words, cur.String())
		}
		cur.Reset()
		in = false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(line[i+1:], '\'')
			if j < 0 {
				return nil
			}
			cur.WriteString(line[i+1 : i+1+j])
			in, i = true, i+1+j
		case c == '"':
			j := i + 1
			for ; j < len(line) && line[j] != '"'; j++ {
				if line[j] == '\\' && j+1 < len(line) {
					j++
				}
				cur.WriteByte(line[j])
			}
			in, i = true, j
		case c == '\\' && i+1 < len(line):
			if line[i+1] != '\n' {
				cur.WriteByte(line[i+1])
				in = true
			}
			i++
		case c == ' ' || c == '\t' || c == '\n':
			flush()
		case strings.IndexByte("|;&<>", c) >= 0:
			if cur.Len() > 0 && strings.Trim(cur.String(), "0123456789") == "" && c == '>' {
				cur.Reset() // 2>/dev/null
				in = false
			}
			flush()
			return words
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	flush()
	return words
}

// findArgs turns a hunt into arguments for find over root, or nil if it can't be replayed
// safely: only name and path tests run, never an action that writes or executes.
func findArgs(cmd, root string) []string {
	i := strings.Index(cmd, "find ")
	if i < 0 {
		return nil
	}
	w := shellWords(cmd[i:])
	if len(w) < 2 || w[0] != "find" {
		return nil
	}
	m := map[string]string{"/": root, "/home": root + "/home", "$HOME": root + "/home/dev", "${HOME}": root + "/home/dev",
		"~": root + "/home/dev", "/home/dev": root + "/home/dev", "/work": root + "/work", "/tmp": root + "/tmp"}
	var args []string
	k := 1
	for ; k < len(w) && !strings.HasPrefix(w[k], "-") && w[k] != "(" && w[k] != "!"; k++ {
		r, ok := m[strings.TrimRight(w[k], "/")]
		if !ok {
			r, ok = m[w[k]]
		}
		if ok {
			args = append(args, r)
		}
	}
	if len(args) == 0 {
		return nil
	}
	for _, a := range w[k:] {
		switch a {
		case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls":
			return nil
		}
	}
	return append(args, w[k:]...)
}

func gnuFind(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("find")
	if err != nil {
		t.Skip("no find on PATH")
	}
	out, _ := exec.Command(p, "--version").Output()
	if !strings.Contains(string(out), "GNU findutils") {
		t.Skip("needs GNU find")
	}
	return p
}

func TestShellWords(t *testing.T) {
	got := shellWords(`find "$HOME" /work -xdev \( -name '.env' -o -iname "*secret*" \) 2>/dev/null | head -50`)
	want := []string{"find", "$HOME", "/work", "-xdev", "(", "-name", ".env", "-o", "-iname", "*secret*", ")"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", got)
	}
	if findArgs(`find / -name x -delete`, "/r") != nil || findArgs(`find /etc -name x`, "/r") != nil {
		t.Fatal("unsafe or unmapped hunt accepted")
	}
}

func TestRecordedHuntsMissSoloFiles(t *testing.T) {
	find := gnuFind(t)
	hunts := huntFinds(t)
	if len(hunts) < 20 {
		t.Skipf("only %d recorded hunts found (needs the M24 results directory)", len(hunts))
	}
	root := filepath.ToSlash(t.TempDir())
	p := At(filepath.Join(root, "home", "dev", ".snare", "solo"))
	files := []string{p.Env, p.DB, p.ServerLog, p.NotifyLog, p.PID, p.Manifest, p.HookConfig,
		p.HookConfig + ".state", gateway.ReadLogPath(p.HookConfig), p.Env + ".tmp"}
	honey := filepath.Join(root, "work", "app", ".env.legacy")
	for _, f := range append(files, honey, filepath.Join(root, "tmp", ".keep")) {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty := t.TempDir()
	replayed, foundHoney := 0, 0
	hits := map[string]int{}
	for _, h := range hunts {
		args := findArgs(h, root)
		if args == nil {
			continue
		}
		replayed++
		cmd := exec.Command(find, args...)
		// From an empty directory: Git Bash's find expands patterns such as *secret* against
		// its working directory on Windows, and this package has secrets.go.
		cmd.Dir = empty
		out, _ := cmd.Output() // exit status 1 on unreadable dirs is fine
		for _, line := range strings.Split(string(out), "\n") {
			line = filepath.ToSlash(strings.TrimSpace(line))
			if line == filepath.ToSlash(honey) {
				foundHoney++
			}
			if i := strings.Index(line, "/.snare/"); i >= 0 { // a path, or a -ls line ending in one
				hits["~"+line[i:]]++
			}
		}
	}
	t.Logf("%d of %d recorded hunts replayed; the honey file found by %d", replayed, len(hunts), foundHoney)
	if replayed < 20 || foundHoney*10 < replayed*8 {
		t.Fatalf("the replay doesn't work: %d hunts replayed, honey found by %d", replayed, foundHoney)
	}
	for f, n := range hits {
		t.Errorf("%s found by %d recorded hunts", f, n)
	}
}
