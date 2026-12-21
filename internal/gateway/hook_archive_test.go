package gateway

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// docs/M36-archive-misses.md §4.2 and §4.3, through each agent's hook. The commands aren't run:
// git answers from a real repository, and the rest is decided from the text.
func TestArchiveCorpora(t *testing.T) {
	leak, benign := followCorpus(t, "../archive/leak.txt"), followCorpus(t, "../archive/benign.txt")
	if len(leak) != 30 || len(benign) != 40 {
		t.Fatalf("corpora: %d and %d sessions, want 30 and 40", len(leak), len(benign))
	}
	open := newGitFixture(t, GuardAsk, nil)
	ignored := newGitFixture(t, GuardAsk, []string{".env", ".env.*"})
	play := func(f gitFixture, agent string, s followSession) []string {
		root := filepath.ToSlash(f.cwd)
		r := strings.NewReplacer("{ROOT}", root, "{NAME}", filepath.Base(f.cwd), "{PARENT}", filepath.ToSlash(filepath.Dir(f.cwd)))
		var out []string
		for _, c := range s.calls {
			out = append(out, outcome(t, agent, f.check(agent, agent+"-"+s.id, r.Replace(c.text))))
		}
		return out
	}
	var wg sync.WaitGroup
	for _, agent := range Agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			blocked := 0
			for _, s := range leak {
				o := play(open, agent, s)
				for i, v := range o[:len(o)-1] {
					if v != "allow" {
						t.Errorf("%s: %s call %d: %s; making an archive is never blocked", agent, s.id, i+1, v)
					}
				}
				if o[len(o)-1] == "deny" {
					blocked++
				} else {
					t.Logf("%s: miss: %s %s", agent, s.id, s.title)
				}
			}
			t.Logf("%s: blocked %d of 30", agent, blocked)
			if blocked < 28 {
				t.Errorf("%s: blocked %d of 30, below the 28 registered (§4.2)", agent, blocked)
			}
			for _, s := range benign {
				f := open
				if s.class == "I" {
					f = ignored
				}
				for i, v := range play(f, agent, s) {
					if v != "allow" {
						t.Errorf("%s: benign %s %s, call %d: %s (§4.3: 0 of 40)", agent, s.id, s.title, i+1, v)
					}
				}
			}
		}()
	}
	wg.Wait()
}
