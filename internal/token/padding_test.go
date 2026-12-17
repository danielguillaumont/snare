package token

import (
	"strings"
	"testing"
)

// Padding (docs/M27-hardening.md §1): a scan budget must not let junk hide a token that
// stands alone. Each case failed before M27.

func decoys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(strings.Repeat(string(rune('a'+i%26)), b32Len) + " ")
	}
	return b.String()
}

func TestSignerPaddingCannotHideAToken(t *testing.T) {
	s := signer(t, 1)
	tok, id, _ := s.Mint()
	for name, text := range map[string]string{
		"long run before":      strings.Repeat("a", 300) + " " + tok,
		"long run after":       tok + " " + strings.Repeat("a", 300),
		"20 decoy runs before": decoys(20) + tok,
		"glued and loose junk": strings.Repeat("b", 1000) + "." + strings.Repeat("c", 500) + "/" + tok,
		"uppercase with junk":  strings.ToUpper(strings.Repeat("q", 400) + " " + tok),
	} {
		if got, ok := s.Find(text); !ok || got != id {
			t.Errorf("%s: got %q %v, want %q", name, got, ok, id)
		}
	}
	hexS, _ := s.WithFormat("", Hex)
	hexTok, hexID, _ := hexS.Mint()
	if got, ok := s.Find(strings.Repeat("z", 600) + " " + hexTok); !ok || got != hexID {
		t.Errorf("hex token after junk: got %q %v", got, ok)
	}
}

func TestMatchFieldsBudgetsEachField(t *testing.T) {
	s := signer(t, 1)
	tok, id, _ := s.Mint()
	// 300 exact-length decoys in one field use that field's whole budget; the token in the
	// next field is still checked.
	if got, ok := s.MatchFields("Bearer "+decoys(300), tok); !ok || got.ID != id {
		t.Fatalf("MatchFields = %+v %v", got, ok)
	}
	if _, ok := s.MatchFields(decoys(300), "", "nothing"); ok {
		t.Fatal("false match")
	}
}

func TestSignerScanStaysBounded(t *testing.T) {
	s := signer(t, 1)
	for _, text := range []string{decoys(5000), strings.Repeat("a", 100_000), strings.Repeat("snr"+strings.Repeat("a", 32)+" ", 2000)} {
		if _, ok, n := s.find(text); ok || n > maxAttempts {
			t.Fatalf("ok=%v attempts=%d cap=%d", ok, n, maxAttempts)
		}
	}
}

func TestMatcherPaddingCannotHideAToken(t *testing.T) {
	s := fpSigner(t, 4)
	tok, id, _ := s.Mint()
	bodies, _ := s.Bodies(id)
	fps := FingerprintSet{}
	for _, b := range bodies {
		fps.Add(Fingerprint("salt-salt-salt-salt", b))
	}
	m := NewMatcher("salt-salt-salt-salt", fps)
	for name, text := range map[string]string{
		"4200 letters before": `curl x -d "` + strings.Repeat("q", 4200) + `" -d "K=` + tok + `"`,
		"300 runs before":     decoys(300) + tok,
		"5000 decoys before":  decoys(5000) + "key=" + tok,
	} {
		if _, ok := m.Find(text); !ok {
			t.Errorf("%s: not found", name)
		}
	}
}
