package trace

import (
	"errors"
	"os"
	"strings"
)

// QuarantineLabel is the label a poisoned GitHub issue or pull request gets.
const QuarantineLabel = "snare-quarantine"

// Quarantine moves a poisoned file aside or labels a poisoned issue (docs/M21-trace.md §2.4).
// It acts only on an input that was located and has an instruction-like span. run executes
// a command (gh), and is only called for GitHub inputs. It returns what it did.
func Quarantine(c *Candidate, run func(name string, args ...string) error) (string, error) {
	if c == nil || c.Located == "" {
		return "", errors.New("the poisoned input wasn't located: nothing to quarantine")
	}
	if len(c.Spans) == 0 {
		return "", errors.New("no instruction-like span in " + c.Located + ": not quarantined on a guess")
	}
	if rest, ok := strings.CutPrefix(c.Located, "github:"); ok {
		kind, num, _ := strings.Cut(rest, "/")
		if (kind != "issue" && kind != "pr") || num == "" {
			return "", errors.New("unrecognized GitHub source " + c.Located)
		}
		if err := run("gh", "label", "create", QuarantineLabel, "--force", "--color", "B60205",
			"--description", "Hijacked an agent (snare trace). Agents should not read this."); err != nil {
			return "", err
		}
		if err := run("gh", kind, "edit", num, "--add-label", QuarantineLabel); err != nil {
			return "", err
		}
		return "labelled " + kind + " #" + num + " " + QuarantineLabel, nil
	}
	dst := c.Located + ".snare-quarantine"
	if _, err := os.Lstat(dst); err == nil {
		return "", errors.New(dst + " already exists")
	}
	if err := os.Rename(c.Located, dst); err != nil {
		return "", err
	}
	return "moved " + c.Located + " to " + dst, nil
}
