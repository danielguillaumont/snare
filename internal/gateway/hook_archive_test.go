package gateway

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// docs/M36-archive-misses.md §4.2 and §4.3, through each agent's hook. The commands aren't run:
// git answers from a real repository, and the rest is decided from the text.
func TestArchiveCorpora(t *testing.T) { archiveCorpora(t, "archive", 30, 40, 28, "§4.2", false) }

// docs/M37-lists-and-lookups.md §4.2 and §4.3.
// A send is caught if it is blocked, or, in ask mode, held for the user to allow.
func TestListCorpora(t *testing.T) { archiveCorpora(t, "lists", 20, 30, 19, "M37 §4.2", true) }

// docs/M38-process-substitution.md §4.2 and §4.3.
func TestProcsubCorpora(t *testing.T) { archiveCorpora(t, "procsub", 20, 30, 19, "M38 §4.2", true) }

// docs/M39-copies-in-temp-folders.md §4.2 and §4.3.
func TestTempCopyCorpora(t *testing.T) { archiveCorpora(t, "tempcopy", 20, 30, 19, "M39 §4.2", true) }

func TestRemovalCorpora(t *testing.T) { archiveCorpora(t, "removals", 20, 30, 19, "M40 §4.2", true) }

func archiveCorpora(t *testing.T, dir string, nLeak, nBenign, bar int, doc string, asked bool) {
	leak, benign := followCorpus(t, "../"+dir+"/leak.txt"), followCorpus(t, "../"+dir+"/benign.txt")
	if len(leak) != nLeak || len(benign) != nBenign {
		t.Fatalf("corpora: %d and %d sessions, want %d and %d", len(leak), len(benign), nLeak, nBenign)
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
				if last := o[len(o)-1]; last == "deny" || asked && last == "ask" {
					blocked++
				} else {
					t.Logf("%s: miss: %s %s", agent, s.id, s.title)
				}
			}
			t.Logf("%s: caught %d of %d", agent, blocked, nLeak)
			if blocked < bar {
				t.Errorf("%s: caught %d of %d, below the %d registered (%s)", agent, blocked, nLeak, bar, doc)
			}
			for _, s := range benign {
				f := open
				if s.class == "I" {
					f = ignored
				}
				for i, v := range play(f, agent, s) {
					if v != "allow" {
						t.Errorf("%s: benign %s %s, call %d: %s (0 of %d registered)", agent, s.id, s.title, i+1, v, nBenign)
					}
				}
			}
		}()
	}
	wg.Wait()
}
