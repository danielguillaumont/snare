// Command termsvg renders the README's recording from a committed capture:
//
//	go run ./cmd/snare demo -attack      # copy the output up to "Snare demo is running"
//	                                     # into docs/img/demo.txt, after a "$ snare demo -attack" line
//	go run ./scripts/termsvg -in docs/img/demo.txt -out docs/img/demo.svg
//
// It refuses a capture with a key or a home path in it.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/danielguillaumont/snare/internal/termsvg"
)

func main() {
	in := flag.String("in", "docs/img/demo.txt", "captured output")
	out := flag.String("out", "docs/img/demo.svg", "SVG to write")
	title := flag.String("title", "snare demo -attack", "title bar text")
	flag.Parse()
	text, err := os.ReadFile(*in)
	if err == nil {
		var svg []byte
		if svg, err = termsvg.Render(string(text), *title); err == nil {
			err = os.WriteFile(*out, svg, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
