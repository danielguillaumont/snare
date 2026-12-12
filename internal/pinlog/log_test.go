package pinlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func entry(server, version, tool, c string) Entry {
	return Entry{Server: server, Package: "npm:@example/" + server, Version: version, Tool: tool, FP: strings.Repeat(c, 64)}
}

func TestSignVerifyAppendOnly(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	l := &Log{}
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	if n, _, err := l.Append([]Entry{entry("files", "1.0.0", "read_file", "a"), entry("files", "1.0.0", "write_file", "b"), entry("files", "1.0.0", "read_file", "a")}, "2026-12-12"); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	note1 := l.Head(now).Sign(priv)
	v1, err := Verify(l.EntriesFile(), note1, pub, nil)
	if err != nil || len(v1.Entries) != 2 || v1.Entries[0].FirstSeen != "2026-12-12" {
		t.Fatal(err)
	}
	// It grows: verified against the previous checkpoint.
	l.Append([]Entry{entry("files", "1.1.0", "read_file", "c")}, "2026-12-13")
	note2 := l.Head(now.Add(24 * time.Hour)).Sign(priv)
	if _, err := Verify(l.EntriesFile(), note2, pub, &v1.Checkpoint); err != nil {
		t.Fatal(err)
	}

	// Each forgery fails.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(l.EntriesFile(), l.Head(now).Sign(other), pub, nil); err == nil {
		t.Error("wrong key accepted")
	}
	tampered := strings.Replace(string(l.EntriesFile()), strings.Repeat("c", 64), strings.Repeat("d", 64), 1)
	if _, err := Verify([]byte(tampered), note2, pub, nil); err == nil {
		t.Error("tampered entry accepted")
	}
	// A rewritten history, validly signed, is caught by the append-only check.
	rw := &Log{}
	rw.Append([]Entry{entry("files", "1.0.0", "read_file", "e"), entry("files", "1.0.0", "write_file", "b"), entry("files", "1.1.0", "read_file", "c")}, "2026-12-12")
	if _, err := Verify(rw.EntriesFile(), rw.Head(now).Sign(priv), pub, &v1.Checkpoint); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Errorf("rewrite: %v", err)
	}
	// A shrunk log too.
	if _, err := Verify(note1[:0], (&Log{}).Head(now).Sign(priv), pub, &v1.Checkpoint); err == nil {
		t.Error("shrunk log accepted")
	}
	if _, err := OpenCheckpoint([]byte("x\n1\nAAAA\nnow\n"), pub); err == nil {
		t.Error("unsigned checkpoint accepted")
	}
}

func TestEntryValidation(t *testing.T) {
	good := entry("files", "1.0.0", "read_file", "a")
	if good.Valid() != nil {
		t.Fatal("good entry rejected")
	}
	for name, e := range map[string]Entry{
		"control char": {Server: "a\nb", Package: good.Package, Version: "1", Tool: "t", FP: good.FP},
		"long server":  {Server: strings.Repeat("s", 129), Package: good.Package, Version: "1", Tool: "t", FP: good.FP},
		"package":      {Server: "s", Package: "git:https://x", Version: "1", Tool: "t", FP: good.FP},
		"version":      {Server: "s", Package: good.Package, Version: "1 2", Tool: "t", FP: good.FP},
		"tool":         {Server: "s", Package: good.Package, Version: "1", Tool: "<script>", FP: good.FP},
		"fp":           {Server: "s", Package: good.Package, Version: "1", Tool: "t", FP: "XYZ"},
	} {
		if e.Valid() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := ParseEntries([]byte(`{"server":"s","package":"npm:x","version":"1","tool":"t","fp":"` + good.FP + `","first_seen":"","extra":1}` + "\n")); err == nil {
		t.Error("unknown field accepted")
	}
	if _, _, err := ParseEntries([]byte(`{"package":"npm:x","server":"s","version":"1","tool":"t","fp":"` + good.FP + `","first_seen":""}` + "\n")); err == nil {
		t.Error("non-canonical line accepted")
	}
}

// A later package claiming a known server name is refused on append and ignored by the index.
func TestServerNameSquatting(t *testing.T) {
	l := &Log{}
	l.Append([]Entry{entry("github", "1.0.0", "create_issue", "a")}, "2026-12-12")
	squat := Entry{Server: "github", Package: "npm:totally-github", Version: "6.6.6", Tool: "create_issue", FP: strings.Repeat("e", 64)}
	n, refused, err := l.Append([]Entry{squat}, "2026-12-13")
	if err != nil || n != 0 || len(refused) != 1 {
		t.Fatalf("%d %v %v", n, refused, err)
	}
	// Even if such an entry got into a log, the index ignores it.
	forged := &Log{Entries: []Entry{entry("github", "1.0.0", "create_issue", "a"), squat}}
	if forged.Index().Check("github", "create_issue", squat.FP) != Unlisted {
		t.Fatal("squatted definition listed")
	}
}

func TestIndex(t *testing.T) {
	l := &Log{}
	l.Append([]Entry{entry("files", "1.0.0", "read_file", "a"), entry("files", "1.1.0", "read_file", "c")}, "2026-12-12")
	ix := l.Index()
	for _, c := range []struct {
		server, tool, fp string
		want             Verdict
	}{
		{"files", "read_file", strings.Repeat("a", 64), Listed},
		{"files", "read_file", strings.Repeat("c", 64), Listed},
		{"files", "read_file", strings.Repeat("f", 64), Unlisted},
		{"files", "new_tool", strings.Repeat("a", 64), Unlisted},
		{"private-crm", "read_file", strings.Repeat("a", 64), Unknown},
		{"", "read_file", strings.Repeat("a", 64), Unknown},
	} {
		if got := ix.Check(c.server, c.tool, c.fp); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
	var nilIx *Index
	if nilIx.Check("files", "x", "y") != Unknown {
		t.Error("nil index")
	}
}
