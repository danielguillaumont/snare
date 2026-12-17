package termsvg

import (
	"os"
	"strings"
	"testing"
)

func TestRenderRefusesKeysAndPaths(t *testing.T) {
	for _, text := range []string{
		"$ snare demo\n  Sign in with this viewer key:\n    snk_u32ngyshuyelwdemu2l3\n",
		`$ snare demo` + "\n" + `  Everything lives in C:\Users\someone\AppData` + "\n",
		"$ snare demo\n  /home/runner/x\n",
	} {
		if _, err := Render(text, "t"); err == nil {
			t.Errorf("rendered %q", text)
		}
	}
}

func TestRenderEscapesAndClassifies(t *testing.T) {
	svg, err := Render("$ snare demo -attack\nWhat <Snare> recorded:\n  stages: recon > collection\n", "t")
	if err != nil {
		t.Fatal(err)
	}
	s := string(svg)
	for _, want := range []string{`class="l c"`, `class="l h"`, "What &lt;Snare&gt; recorded:", "recon &gt; collection", "prefers-reduced-motion"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// docs/M29-front-door.md exit criterion 5: the README's recording is exactly what the
// committed capture renders to.
func TestCommittedRecordingMatchesCapture(t *testing.T) {
	text, err := os.ReadFile("../../docs/img/demo.txt")
	if err != nil {
		t.Fatal(err)
	}
	want, err := Render(string(text), "snare demo -attack")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../docs/img/demo.svg")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(got), "\r\n", "\n") != string(want) {
		t.Fatal("docs/img/demo.svg is stale: go run ./scripts/termsvg")
	}
}
