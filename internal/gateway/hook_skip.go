package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"time"
)

// MaxPayload bounds what one hook run reads. A PreToolUse input bigger than this can't be
// checked in full, so it is blocked (docs/M27-hardening.md §1.2): a 16 MiB tool call is not
// a normal coding step, and letting it through unchecked is a bypass.
const MaxPayload = 16 << 20

// skipLogMax bounds the skipped-checks log; past it the log starts again from one older copy.
const skipLogMax = 128 << 10

// Skip is one check the hook didn't make, or made without seeing all of the input
// (docs/M27-hardening.md §4). Hooks fail open on purpose (docs/M18-agent-hooks.md §2.2);
// the log makes that visible in snare status instead of silent.
type Skip struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

func skipLog(stateFile string) string { return stateFile + ".skipped" }

// RecordSkip appends a skipped check to the log next to stateFile. Errors are ignored: the
// log is best effort, and a hook never fails because of it.
func RecordSkip(stateFile, reason string) { recordSkip(stateFile, reason, skipLogMax) }

func recordSkip(stateFile, reason string, skipLogMax int64) {
	if stateFile == "" {
		return
	}
	path := skipLog(stateFile)
	if fi, err := os.Stat(path); err == nil && fi.Size() > skipLogMax {
		_ = os.Rename(path, path+".1")
	}
	line, _ := json.Marshal(Skip{At: time.Now().UTC(), Reason: contextSafeText(reason)})
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}

// ReadSkips counts skipped checks since a time and returns the latest one.
func ReadSkips(stateFile string, since time.Time) (n int, last Skip, err error) {
	for _, p := range []string{skipLog(stateFile) + ".1", skipLog(stateFile)} {
		f, e := os.Open(p)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return n, last, e
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var s Skip
			if json.Unmarshal(sc.Bytes(), &s) != nil || s.At.Before(since) {
				continue
			}
			n++
			if !s.At.Before(last.At) {
				last = s
			}
		}
		f.Close()
	}
	return n, last, nil
}

// contextSafeText keeps a reason short and on one line.
func contextSafeText(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return string(bytes.ReplaceAll([]byte(s), []byte("\n"), []byte(" ")))
}

// HandleInput reads one event (at most MaxPayload bytes) and checks it.
func (h *Hook) HandleInput(ctx context.Context, r io.Reader) Verdict {
	v, _ := h.handleInput(ctx, r)
	return v
}

func (h *Hook) handleInput(ctx context.Context, r io.Reader) (Verdict, hookPayload) {
	payload, err := io.ReadAll(io.LimitReader(r, MaxPayload+1))
	if err != nil {
		h.skip("input: " + err.Error())
		return Verdict{}, hookPayload{}
	}
	if len(payload) <= MaxPayload {
		return h.handle(ctx, payload)
	}
	// Too large to parse: the event name is near the start in every agent's format.
	head := bytes.ToLower(payload[:4096])
	if bytes.Contains(head, []byte(`"posttooluse"`)) {
		h.skip("tool result too large to check")
		return Verdict{}, hookPayload{Phase: phasePost}
	}
	pre := hookPayload{Phase: phasePre}
	if !h.Cfg.blocks() {
		h.skip("tool input too large to check (block: false)")
		return Verdict{}, pre
	}
	h.skip("tool input too large to check: blocked")
	return Verdict{Block: true, Reason: failedText}, pre
}

func (h *Hook) skip(reason string) {
	if h.Log != nil {
		h.Log.Warn("hook check skipped", "reason", reason)
	}
	RecordSkip(h.Cfg.StateFile, reason)
}
