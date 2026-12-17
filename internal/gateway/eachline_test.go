package gateway

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// docs/M27-hardening.md §3: a peer that never sends a newline can't grow memory without limit.
func TestEachLineIsBounded(t *testing.T) {
	defer func(old int) { maxLine = old }(maxLine)
	maxLine = 1 << 20
	endless := io.LimitReader(neverNewline{}, 64<<20)
	n := 0
	err := eachLine(endless, func([]byte) error { n++; return nil })
	if !errors.Is(err, ErrLineTooLong) || n != 0 {
		t.Fatalf("err=%v lines=%d", err, n)
	}
	// Lines under the bound, including ones longer than the read buffer, arrive whole.
	long := strings.Repeat("x", 200<<10)
	var got []string
	if err := eachLine(strings.NewReader("a\n"+long+"\nend"), func(b []byte) error { got = append(got, string(b)); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "a\n" || got[1] != long+"\n" || got[2] != "end" {
		t.Fatalf("lines: %d", len(got))
	}
}

type neverNewline struct{}

func (neverNewline) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}
