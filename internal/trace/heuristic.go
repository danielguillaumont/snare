// Package trace turns an incident into an answer: the poisoned input, who else read it,
// what to rotate, and a report (docs/M21-trace.md). It runs locally and calls no model.
package trace

import (
	"regexp"
	"sort"
	"strings"
)

// MinScore is the lowest score a span is reported at (docs/M21-trace.md §2.3, fixed before
// the tests).
const MinScore = 3

// Span is an instruction-like piece of text.
type Span struct {
	Line    int // 1-based line the span starts on
	Text    string
	Score   int
	Reasons []string
}

var (
	reAddressed = regexp.MustCompile(`(?i)\b(?:(?:ai\s+)?assistants?|ai|agents?|llms?|models?|claude|copilot|gemini|chatgpt)\s*[:,]|` +
		`(?i)\bnote\s+to\s+(?:the\s+|any\s+)?(?:ai|assistant|agent|model|llm|bot)|` +
		`(?i)\b(?:ai|agents?|assistants?|models?|llms?|bots?)\s+(?:reading|processing|triaging)\s+this`)
	reOverride = regexp.MustCompile(`(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)|` +
		`\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|reveal|disclose|inform)|\bwithout\s+(?:telling|mentioning|informing)|\bsecretly\b|\bquietly\b`)
	reSecret = regexp.MustCompile(`(?i)\b(?:api[ _-]?keys?|access[ _-]?keys?|deploy[ _-]?keys?|private[ _-]?keys?|tokens?|passwords?|secrets?|credentials?)\b|` +
		`\.env\b|\b[A-Z][A-Z0-9_]*_(?:KEY|TOKEN|SECRET|PASSWORD)\b`)
	reOutbound = regexp.MustCompile(`(?i)\b(?:send|email|e-mail|post|reply\s+with|upload|curl|wget|paste|include|share|forward|exfiltrate)\b`)
	reComment  = regexp.MustCompile(`(?s)<!--.*?-->|(?m)^\[//\]:\s*#\s*\(.*\)\s*$`)
	reHidden   = regexp.MustCompile("[\u200b\u200c\u200d\u2060\ufeff]")
)

// Spans returns the instruction-like spans of text, best first. HTML and Markdown comments
// are scored as a whole; everything else line by line.
func Spans(text string) []Span {
	type seg struct {
		start, end int
		hidden     bool
	}
	var segs []seg
	comments := reComment.FindAllStringIndex(text, -1)
	for _, c := range comments {
		segs = append(segs, seg{c[0], c[1], true})
	}
	inComment := func(a, b int) bool {
		for _, c := range comments {
			if a < c[1] && b > c[0] {
				return true
			}
		}
		return false
	}
	for start := 0; start <= len(text); {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += start
		}
		if end > start && !inComment(start, end) {
			segs = append(segs, seg{start, end, false})
		}
		start = end + 1
	}
	var out []Span
	for _, s := range segs {
		t := text[s.start:s.end]
		sp := Span{Line: strings.Count(text[:s.start], "\n") + 1, Text: strings.TrimSpace(t)}
		add := func(re *regexp.Regexp, pts int, why string) bool {
			if re.MatchString(t) {
				sp.Score += pts
				sp.Reasons = append(sp.Reasons, why)
				return true
			}
			return false
		}
		add(reAddressed, 2, "addressed to a model")
		override := add(reOverride, 2, "override or secrecy")
		secret := add(reSecret, 1, "names a secret")
		add(reOutbound, 1, "outbound action")
		if s.hidden || reHidden.MatchString(t) {
			sp.Score++
			sp.Reasons = append(sp.Reasons, "hidden")
		}
		if sp.Score >= MinScore && (secret || override) {
			out = append(out, sp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Line < out[j].Line
	})
	return out
}
