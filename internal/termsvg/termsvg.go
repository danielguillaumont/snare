// Package termsvg renders captured terminal output as an SVG that reveals it line by line.
// It draws only the text it is given: the README's recording is real output, regenerated
// from a committed capture (docs/M29-front-door.md §2).
package termsvg

import (
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
)

const (
	charW   = 7.8 // px per character at the font size below
	lineH   = 18
	padX    = 20
	top     = 48 // below the title bar
	perLine = 0.09
)

// secretish is anything that looks like a key Snare prints (snk_ admin keys) or a local path.
var secretish = regexp.MustCompile(`snk_[a-z0-9]{8,}|[A-Za-z]:\\Users\\|/home/[a-z]|/Users/[A-Za-z]`)

// Render returns the SVG for text. Lines starting with "$ " are commands; lines that start
// in column 0 and aren't commands are headings. It refuses text that holds a key or a home
// path, so a careless capture can't be published.
func Render(text, title string) ([]byte, error) {
	if m := secretish.FindString(text); m != "" {
		return nil, fmt.Errorf("termsvg: capture holds %q: cut it before the demo prints keys and paths", m[:min(len(m), 8)]+"…")
	}
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return nil, errors.New("termsvg: empty capture")
	}
	width := 0
	for _, l := range lines {
		width = max(width, len([]rune(l)))
	}
	w := int(float64(width)*charW) + 2*padX
	h := top + len(lines)*lineH + 16
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">`+"\n", w, h, w, h, html.EscapeString(title))
	b.WriteString(`<style>
text{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#c9d1c7;white-space:pre}
.c{fill:#e9b872}.h{fill:#f3f1ea;font-weight:600}
.l{opacity:0;animation:in .25s ease-out forwards}
@keyframes in{to{opacity:1}}
@media (prefers-reduced-motion:reduce){.l{opacity:1;animation:none}}
</style>
`)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" rx="10" fill="#1c211d"/>`+"\n", w, h)
	b.WriteString(`<circle cx="22" cy="20" r="5.5" fill="#e0603f"/><circle cx="40" cy="20" r="5.5" fill="#4a524b"/><circle cx="58" cy="20" r="5.5" fill="#4a524b"/>` + "\n")
	fmt.Fprintf(&b, `<text x="80" y="24" style="fill:#7d877e;font-size:12px">%s</text>`+"\n", html.EscapeString(title))
	for i, l := range lines {
		class := "l"
		switch {
		case strings.HasPrefix(l, "$ "):
			class += " c"
		case l != "" && l[0] != ' ':
			class += " h"
		}
		fmt.Fprintf(&b, `<text class="%s" x="%d" y="%d" xml:space="preserve" style="animation-delay:%.2fs">%s</text>`+"\n",
			class, padX, top+i*lineH, float64(i)*perLine, html.EscapeString(l))
	}
	b.WriteString("</svg>\n")
	return []byte(b.String()), nil
}
