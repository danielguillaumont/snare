// Package guard recognizes the user's own secrets in agent tool calls without holding them
// (docs/M28-guard.md). It keeps salted, truncated HMACs of secret values, and only of values
// too random to guess back from a fingerprint.
package guard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
)

// Secret is one value found on the machine. Value never leaves this package's callers'
// memory: only Name and the fingerprint are written anywhere.
type Secret struct {
	Name  string
	Value string
	Path  string // the file it was read from; empty for an environment variable
}

// Entry is what a hook config holds for one guarded secret.
type Entry struct {
	FP   string `json:"fp"`
	Name string `json:"name"`
}

// Floor: a value is fingerprinted only if it is at least MinLen characters and its estimated
// entropy is at least MinBits (docs/M28-guard.md §4).
const (
	MinLen  = 16
	MinBits = 64
)

const fpDomain = "snare/guard/v1|"

// NewSalt returns a fresh random salt, base64.
func NewSalt() (string, error) {
	// 128 bits, hex: like the honey salt, short enough not to read as a credential to the
	// secret scanners M26 runs over Snare's own files.
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Fingerprint is HMAC-SHA256(salt, domain + value), truncated to 16 bytes, hex.
func Fingerprint(salt, value string) string {
	m := hmac.New(sha256.New, []byte(salt))
	m.Write([]byte(fpDomain + value))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// commonWords are removed before the floor's length check: a value that is mostly a word and
// a year is guessable whatever its length.
var commonWords = []string{"password", "passwd", "secret", "admin", "letmein", "welcome", "summer",
	"winter", "spring", "autumn", "qwerty", "changeme", "monkey", "dragon", "master", "login",
	"default", "example", "test", "token", "abc123", "iloveyou", "football", "baseball", "sunshine"}

// Guessable reports why a value is under the floor, or "" if it can be fingerprinted. The
// estimate is a heuristic that errs toward refusing: length × log2(pool of the character
// classes used), and a value must keep 12 characters after common words and digit runs are
// taken out, use at least 8 distinct characters, and not be one character over a quarter of
// its length.
func Guessable(v string) string {
	if len(v) < MinLen {
		return "shorter than 16 characters"
	}
	var lower, upper, digit, other bool
	counts := map[rune]int{}
	for _, r := range v {
		counts[r]++
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	pool := 0
	for _, c := range []struct {
		on bool
		n  int
	}{{lower, 26}, {upper, 26}, {digit, 10}, {other, 32}} {
		if c.on {
			pool += c.n
		}
	}
	n := len([]rune(v))
	if bits := float64(n) * math.Log2(float64(pool)); bits < MinBits {
		return "under 64 bits of estimated entropy"
	}
	if len(counts) < 8 {
		return "too few distinct characters"
	}
	for _, c := range counts {
		if c*4 > n {
			return "one character repeats too often"
		}
	}
	rest := strings.ToLower(v)
	for _, w := range commonWords {
		rest = strings.ReplaceAll(rest, w, "")
	}
	stripped := strings.Builder{}
	digits := 0
	flush := func() {
		if digits > 0 && digits < 3 { // short digit runs stay; years and counters go
			stripped.WriteString(strings.Repeat("0", digits))
		}
		digits = 0
	}
	for _, r := range rest {
		if r >= '0' && r <= '9' {
			digits++
			continue
		}
		flush()
		stripped.WriteRune(r)
	}
	flush()
	if len([]rune(stripped.String())) < 12 {
		return "mostly common words and numbers"
	}
	return ""
}

// Set is the fingerprints a hook checks against.
type Set struct {
	salt  string
	names map[string]string // fp -> name
}

// NewSet builds a matcher from a salt and entries.
func NewSet(salt string, entries []Entry) *Set {
	s := &Set{salt: salt, names: make(map[string]string, len(entries))}
	for _, e := range entries {
		s.names[e.FP] = e.Name
	}
	return s
}

// Len is the number of guarded secrets.
func (s *Set) Len() int { return len(s.names) }

// Build fingerprints the secrets above the floor under a new salt. It returns the entries, and
// the names of secrets it refused with the reason.
func Build(secrets []Secret) (salt string, entries []Entry, refused []Entry, err error) {
	if salt, err = NewSalt(); err != nil {
		return "", nil, nil, err
	}
	seen := map[string]bool{}
	for _, s := range secrets {
		if why := Guessable(s.Value); why != "" {
			refused = append(refused, Entry{Name: s.Name, FP: why})
			continue
		}
		fp := Fingerprint(salt, s.Value)
		if seen[fp] {
			continue // the same value in two places: the first name wins
		}
		seen[fp] = true
		entries = append(entries, Entry{FP: fp, Name: s.Name})
	}
	return salt, entries, refused, nil
}

// Find returns the names of guarded secrets that appear in any of the texts, each once, in the
// order found.
func (s *Set) Find(texts ...string) []string {
	if s == nil || len(s.names) == 0 {
		return nil
	}
	var out []string
	hit := map[string]bool{}
	for _, t := range texts {
		for _, c := range Candidates(t) {
			if name, ok := s.names[Fingerprint(s.salt, c)]; ok && !hit[name] {
				hit[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// secretClass is the characters keys are made of.
func secretClass(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '+' || b == '/' || b == '=' || b == '_' || b == '-' || b == '.' || b == '~'
}

// wordClass is anything but whitespace, quotes and brackets: passwords with symbols.
func wordClass(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', '(', ')', '[', ']', '{', '}', '<', '>', ',', ';', '|', '&':
		return false
	}
	return b > ' '
}

// Candidates cuts text into the values a secret could stand as (docs/M28-guard.md §5): maximal
// runs of key characters, and of non-space characters, of MinLen or more; for each, the part
// after the first '=' or ':', the run without trailing '.' or '-', and a URL's password. No windows inside runs: a
// secret in a tool call stands between separators, as it does in its file.
func Candidates(text string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(c string) {
		if len(c) >= MinLen && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, class := range []func(byte) bool{secretClass, wordClass} {
		for i := 0; i < len(text); {
			if !class(text[i]) {
				i++
				continue
			}
			j := i + 1
			for j < len(text) && class(text[j]) {
				j++
			}
			if r := text[i:j]; len(r) >= MinLen {
				add(r)
				if k := strings.IndexByte(r, '='); k >= 0 && k < len(r)-1 {
					add(r[k+1:])
				}
				if k := strings.IndexByte(r, ':'); k >= 0 && k < len(r)-1 {
					add(r[k+1:])
				}
				add(strings.TrimRight(r, ".-"))
				// scheme://user:password@host: the password may itself hold '@' or ':', so the
				// user info runs to the last '@' and the password starts after its first ':'.
				if k := strings.Index(r, "://"); k >= 0 {
					if at := strings.LastIndexByte(r, '@'); at > k+3 {
						if _, pass, ok := strings.Cut(r[k+3:at], ":"); ok {
							add(pass)
						}
					}
				}
			}
			i = j
		}
	}
	return out
}
