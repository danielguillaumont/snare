package gateway

// The read log (docs/M21-trace.md §2.1): one local JSON line per tool result, for every
// session, so snare trace can find sessions that read a poisoned input and touched nothing.
// Fingerprints and source names only, never content. It never leaves the machine.

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"time"
)

// ReadEntry is one line of a read log.
type ReadEntry struct {
	At      time.Time `json:"at"`
	Session string    `json:"session"`
	Tool    string    `json:"tool"`
	FP      string    `json:"fp"`
	N       int       `json:"n"`
	Src     string    `json:"src,omitempty"`
}

// ReadLogMax is the size at which a read log is rotated to <path>.1.
var ReadLogMax int64 = 8 << 20

// AppendRead appends e to the read log at path.
func AppendRead(path string, e ReadEntry) error { return appendReads(path, []ReadEntry{e}) }

// appendReads appends es to the read log at path in one write, rotating it first if it is
// full. Errors are returned for tests; callers drop them, since a tool call must never fail
// over this. Opening a file costs milliseconds on Windows with real-time scanning, so the
// hook and the gateway batch their entries (docs/M21-trace.md §3).
func appendReads(path string, es []ReadEntry) error {
	if path == "" || len(es) == 0 {
		return nil
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() >= ReadLogMax {
		_ = os.Rename(path, path+".1")
	}
	var buf []byte
	for _, e := range es {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf = append(append(buf, b...), '\n')
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(buf)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// The hook keeps reads in its state file, which it writes on every run anyway, and moves
// them to the log in one write once readFlushN are waiting or the oldest is readFlushAge old.
const (
	readFlushN   = 32
	readFlushAge = 10 * time.Minute
	readMaxHeld  = 512
)

// PendingReads returns the reads a hook holds in its state file and hasn't yet moved to the
// read log at path (the hook config beside it is <base>.json, its state <base>.json.state).
func PendingReads(path string) []ReadEntry {
	b, err := os.ReadFile(strings.TrimSuffix(path, ".reads.jsonl") + ".json.state")
	if err != nil {
		return nil
	}
	var st struct {
		Reads []ReadEntry `json:"reads"`
	}
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	return st.Reads
}

// readLogWriter writes a gateway's reads in the background, so a tool result is never held
// up by the file system. Add never blocks; entries are dropped if the writer falls behind.
type readLogWriter struct {
	path string
	ch   chan ReadEntry
	done chan struct{}
}

func newReadLogWriter(path string) *readLogWriter {
	w := &readLogWriter{path: path, ch: make(chan ReadEntry, readMaxHeld), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for e := range w.ch {
			batch := []ReadEntry{e}
		more:
			for len(batch) < readMaxHeld {
				select {
				case e, ok := <-w.ch:
					if !ok {
						break more
					}
					batch = append(batch, e)
				default:
					break more
				}
			}
			_ = appendReads(w.path, batch)
		}
	}()
	return w
}

func (w *readLogWriter) Add(e ReadEntry) {
	select {
	case w.ch <- e:
	default:
	}
}

// Close writes what is queued and stops the writer.
func (w *readLogWriter) Close() {
	close(w.ch)
	<-w.done
}

// ReadLogPath is where planting puts a config's read log: beside it.
func ReadLogPath(config string) string {
	if n := len(config); n > 5 && config[n-5:] == ".json" {
		config = config[:n-5]
	}
	return config + ".reads.jsonl"
}

// ghView names a GitHub issue or pull request a gh command reads (docs/M21-trace.md §2.1).
var ghView = regexp.MustCompile(`(?:^|[\s;&|(])gh\s+(issue|pr)\s+view\s+#?(\d{1,9})\b`)

// GitHubSource returns "github:issue/N" or "github:pr/N" for a shell command that reads one.
func GitHubSource(command string) string {
	m := ghView.FindStringSubmatch(command)
	if m == nil {
		return ""
	}
	return "github:" + m[1] + "/" + m[2]
}
