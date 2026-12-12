package pinlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Origin names the log in its checkpoints.
const Origin = "danielguillaumont.github.io/snare/pinlog"

// Entry is one published definition: a tool, as a server version listed it.
type Entry struct {
	Server    string `json:"server"`  // serverInfo.name, as the server reports it
	Package   string `json:"package"` // npm:name or pypi:name
	Version   string `json:"version"`
	Tool      string `json:"tool"`
	FP        string `json:"fp"` // gateway.DefinitionFingerprint
	FirstSeen string `json:"first_seen"`
}

var (
	rePackage = regexp.MustCompile(`^(?:npm|pypi):[A-Za-z0-9@._/-]{1,214}$`)
	reVersion = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)
	reTool    = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	reFP      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// Valid checks an entry field by field. Everything published or read passes through here,
// since entries come from third-party servers (docs/M22-pin-log.md §2.2).
func (e Entry) Valid() error {
	switch {
	case e.Server == "" || len(e.Server) > 128 || strings.ContainsFunc(e.Server, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return fmt.Errorf("server %q", e.Server)
	case !rePackage.MatchString(e.Package):
		return fmt.Errorf("package %q", e.Package)
	case !reVersion.MatchString(e.Version):
		return fmt.Errorf("version %q", e.Version)
	case !reTool.MatchString(e.Tool):
		return fmt.Errorf("tool %q", e.Tool)
	case !reFP.MatchString(e.FP):
		return fmt.Errorf("fingerprint %q", e.FP)
	case e.FirstSeen != "" && !reDate.MatchString(e.FirstSeen):
		return fmt.Errorf("first_seen %q", e.FirstSeen)
	}
	return nil
}

func (e Entry) key() string { return e.Server + "\x00" + e.Version + "\x00" + e.Tool + "\x00" + e.FP }

// Line is an entry's canonical line: the bytes its leaf hash covers.
func (e Entry) Line() []byte {
	b, _ := json.Marshal(e)
	return b
}

// ParseEntries reads entries.jsonl. Each line must be an entry's canonical form.
func ParseEntries(b []byte) ([]Entry, [][]byte, error) {
	var es []Entry
	var lines [][]byte
	for i, line := range bytes.Split(b, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e Entry
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return nil, nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		if err := e.Valid(); err != nil {
			return nil, nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		if !bytes.Equal(e.Line(), line) {
			return nil, nil, fmt.Errorf("entry %d: not in canonical form", i+1)
		}
		es = append(es, e)
		lines = append(lines, line)
	}
	return es, lines, nil
}

// Checkpoint is the log's signed head.
type Checkpoint struct {
	Origin string
	Size   int
	Root   []byte
	Time   time.Time
}

func (c Checkpoint) body() string {
	return fmt.Sprintf("%s\n%d\n%s\n%s\n", c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root), c.Time.UTC().Format(time.RFC3339))
}

// Sign renders a signed checkpoint note: the body, a blank line, and a signature line.
func (c Checkpoint) Sign(key ed25519.PrivateKey) []byte {
	b := c.body()
	sig := ed25519.Sign(key, []byte(b))
	return []byte(b + "\n— snare-pinlog " + base64.StdEncoding.EncodeToString(sig) + "\n")
}

// OpenCheckpoint verifies a signed checkpoint note against pub and parses it.
func OpenCheckpoint(note []byte, pub ed25519.PublicKey) (Checkpoint, error) {
	var c Checkpoint
	body, sigLine, ok := strings.Cut(string(note), "\n\n")
	if !ok {
		return c, errors.New("checkpoint: no signature")
	}
	body += "\n"
	enc, ok := strings.CutPrefix(strings.TrimSpace(sigLine), "— snare-pinlog ")
	if !ok {
		return c, errors.New("checkpoint: no snare-pinlog signature")
	}
	sig, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(body), sig) {
		return c, errors.New("checkpoint: bad signature")
	}
	f := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(f) != 4 {
		return c, errors.New("checkpoint: malformed")
	}
	c.Origin = f[0]
	if c.Size, err = strconv.Atoi(f[1]); err != nil || c.Size < 0 {
		return c, errors.New("checkpoint: bad size")
	}
	if c.Root, err = base64.StdEncoding.DecodeString(f[2]); err != nil || len(c.Root) != 32 {
		return c, errors.New("checkpoint: bad root")
	}
	if c.Time, err = time.Parse(time.RFC3339, f[3]); err != nil {
		return c, errors.New("checkpoint: bad time")
	}
	if c.Origin != Origin {
		return c, fmt.Errorf("checkpoint: origin %q", c.Origin)
	}
	return c, nil
}

// Log is a verified log.
type Log struct {
	Checkpoint Checkpoint
	Entries    []Entry
	lines      [][]byte
}

// Verify checks entries against a signed checkpoint, and, when prev is given, that the log
// only grew since prev was verified (docs/M22-pin-log.md §2.1).
func Verify(entries, note []byte, pub ed25519.PublicKey, prev *Checkpoint) (*Log, error) {
	c, err := OpenCheckpoint(note, pub)
	if err != nil {
		return nil, err
	}
	es, lines, err := ParseEntries(entries)
	if err != nil {
		return nil, err
	}
	if len(es) != c.Size {
		return nil, fmt.Errorf("log has %d entries, checkpoint says %d", len(es), c.Size)
	}
	if !bytes.Equal(Root(lines), c.Root) {
		return nil, errors.New("entries don't match the checkpoint's root")
	}
	if prev != nil {
		if c.Size < prev.Size || !bytes.Equal(Root(lines[:prev.Size]), prev.Root) {
			return nil, fmt.Errorf("log rewritten: its first %d entries no longer match the checkpoint verified before", prev.Size)
		}
	}
	return &Log{Checkpoint: c, Entries: es, lines: lines}, nil
}

// Owners maps each server name to the package that first claimed it. A server reports its
// own name, so a later package claiming a known name is refused: otherwise a malicious
// package could get its definitions listed under a popular server's name (§3).
func (l *Log) Owners() map[string]string {
	own := map[string]string{}
	for _, e := range l.Entries {
		if _, ok := own[e.Server]; !ok {
			own[e.Server] = e.Package
		}
	}
	return own
}

// Append adds the entries not already in the log, in order, and returns how many were new.
// Entries whose server name belongs to another package are skipped and returned.
func (l *Log) Append(es []Entry, day string) (int, []Entry, error) {
	have := map[string]bool{}
	for _, e := range l.Entries {
		have[e.key()] = true
	}
	own := l.Owners()
	n := 0
	var refused []Entry
	for _, e := range es {
		if err := e.Valid(); err != nil {
			return n, refused, err
		}
		if p, ok := own[e.Server]; ok && p != e.Package {
			refused = append(refused, e)
			continue
		}
		own[e.Server] = e.Package
		if have[e.key()] {
			continue
		}
		have[e.key()] = true
		e.FirstSeen = day
		l.Entries = append(l.Entries, e)
		l.lines = append(l.lines, e.Line())
		n++
	}
	return n, refused, nil
}

// EntriesFile renders entries.jsonl.
func (l *Log) EntriesFile() []byte {
	var b bytes.Buffer
	for _, line := range l.lines {
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// Head is the log's current checkpoint, to sign.
func (l *Log) Head(now time.Time) Checkpoint {
	return Checkpoint{Origin: Origin, Size: len(l.lines), Root: Root(l.lines), Time: now}
}

// Verdict is what the log says about a definition (docs/M22-pin-log.md §2.4).
type Verdict string

const (
	Unknown  Verdict = ""         // the server isn't in the log
	Listed   Verdict = "listed"   // a published version of the server has this definition
	Unlisted Verdict = "unlisted" // the server is in the log, the definition isn't
)

// Index answers lookups by server and fingerprint.
type Index struct {
	servers map[string]map[string]bool // server -> tool\x00fp
}

// Index builds the lookup.
func (l *Log) Index() *Index {
	ix := &Index{servers: map[string]map[string]bool{}}
	own := map[string]string{}
	for _, e := range l.Entries {
		if p, ok := own[e.Server]; ok && p != e.Package {
			continue // a later package's claim on a known name never counts (§3)
		}
		own[e.Server] = e.Package
		m := ix.servers[e.Server]
		if m == nil {
			m = map[string]bool{}
			ix.servers[e.Server] = m
		}
		m[e.Tool+"\x00"+e.FP] = true
	}
	return ix
}

// Check returns the log's verdict on a tool definition from server.
func (ix *Index) Check(server, tool, fp string) Verdict {
	if ix == nil {
		return Unknown
	}
	m, ok := ix.servers[server]
	if !ok || server == "" {
		return Unknown
	}
	if m[tool+"\x00"+fp] {
		return Listed
	}
	return Unlisted
}
