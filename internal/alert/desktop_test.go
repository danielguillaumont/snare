package alert

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/store"
)

// docs/M19-solo-mode.md §2, Notifications.

const hostile = `"; rm -rf ~; " $(touch /tmp/pwned) ` + "`id`" + ` & del C:\x '`

func hookAlert() Alert {
	a := New(store.Token{ID: "t1", Kind: "honey_credential", Label: "repo/.env.legacy: PAYMENTS_API_KEY " + hostile},
		store.Event{ID: 7, At: time.Unix(1_700_000_000, 0), Channel: "http", SourceIP: "127.0.0.1", Detail: hostile,
			Layer: "egress", Stage: store.StageExfiltration, Session: "cc-5b1c", IncidentID: 3, Containment: store.ContainBlocked})
	a.Correlate(store.Correlation{Tripwires: 1, Stages: []string{"collection", "exfiltration"}, Touches: 2}, store.StageExfiltration, time.Hour)
	return a
}

func TestDesktopCommandsKeepAlertTextOutOfCommandLines(t *testing.T) {
	a := hookAlert()
	title, body := NotificationText(a)
	if !strings.HasPrefix(title, "Snare: Critical") || !strings.Contains(body, "snare incidents -id 3") || !strings.Contains(body, "blocked") {
		t.Fatalf("title %q body %q", title, body)
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd, err := desktopCommand(goos, title, body)
		if err != nil {
			t.Fatal(goos, err)
		}
		switch goos {
		case "linux":
			// Arguments, no shell: the text may appear only as whole argv entries after "--".
			if filepath.Base(cmd.Path) != "notify-send" && !strings.HasSuffix(cmd.Args[0], "notify-send") {
				t.Fatalf("linux: %v", cmd.Args)
			}
			n := len(cmd.Args)
			if cmd.Args[n-3] != "--" || cmd.Args[n-2] != title || cmd.Args[n-1] != body {
				t.Fatalf("linux args: %q", cmd.Args)
			}
		default:
			// Interpreters: the text travels in the environment only.
			for _, arg := range cmd.Args {
				if strings.Contains(arg, "rm -rf") || strings.Contains(arg, "$(touch") || strings.Contains(arg, "PAYMENTS") {
					t.Fatalf("%s: alert text in argv: %q", goos, cmd.Args)
				}
			}
			env := strings.Join(cmd.Env, "\n")
			if !strings.Contains(env, "SNARE_NOTIFY_TITLE="+title) || !strings.Contains(env, "SNARE_NOTIFY_BODY="+body) {
				t.Fatalf("%s: text not in env", goos)
			}
		}
	}
	if _, err := desktopCommand("plan9", title, body); err == nil {
		t.Fatal("unsupported OS accepted")
	}
}

func TestDesktopSinkLogsFirst(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "notifications.log")
	var ran []string
	s := DesktopSink{LogPath: logPath, GOOS: "linux", run: func(c *exec.Cmd) error {
		ran = append(ran, strings.Join(c.Args, " "))
		return errors.New("no notification daemon")
	}}
	a := hookAlert()
	if err := s.Send(context.Background(), a); err == nil {
		t.Fatal("notifier failure not reported (the outbox retries it)")
	}
	if len(ran) != 1 {
		t.Fatalf("ran %d commands", len(ran))
	}
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, m)
	}
	if len(lines) != 1 || lines[0]["severity"] != "Critical" || lines[0]["incident_id"] != float64(3) || lines[0]["finding_uid"] != a.FindingInfo.UID {
		t.Fatalf("log: %v", lines)
	}
}

func TestDesktopSinkSkipsWarnings(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "n.log")
	s := DesktopSink{LogPath: logPath, GOOS: "linux", run: func(*exec.Cmd) error { t.Fatal("warning notified"); return nil }}
	a := New(store.Token{ID: "t", Kind: store.KindExposure, Label: "x"}, store.Event{Warning: true, At: time.Now()})
	if err := s.Send(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("warning logged as a notification")
	}
}

func TestHookBlockDoesNotClaimAFreeze(t *testing.T) {
	a := hookAlert()
	if strings.Contains(a.FindingInfo.Desc, "froze") || !strings.Contains(a.FindingInfo.Desc, "hook blocked this call") {
		t.Fatalf("desc: %s", a.FindingInfo.Desc)
	}
	gw := New(store.Token{ID: "t", Kind: "honey_credential"}, store.Event{At: time.Now(), Session: "gw-1", Containment: store.ContainBlocked})
	if !strings.Contains(gw.FindingInfo.Desc, "The gateway blocked this call") {
		t.Fatalf("gateway desc changed: %s", gw.FindingInfo.Desc)
	}
}

func TestMuteNoticeIsLoggedAndShown(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "notifications.log")
	var ran []string
	s := DesktopSink{LogPath: logPath, GOOS: "linux", run: func(c *exec.Cmd) error {
		ran = append(ran, strings.Join(c.Args, " "))
		return nil
	}}
	if err := s.Notice(context.Background(), MuteNotice("honey .env in orders-api", "tok1")); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 1 || !strings.Contains(ran[0], "Snare: a tripwire was muted — honey .env in orders-api") ||
		!strings.Contains(ran[0], "snare tokens -enable tok1") {
		t.Fatalf("ran %q", ran)
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(b), &m); err != nil {
		t.Fatal(err)
	}
	if m["kind"] != "tripwire_muted" || m["token_id"] != "tok1" || !strings.HasPrefix(m["title"].(string), "Snare: a tripwire was muted") {
		t.Fatalf("log: %v", m)
	}
}

func TestRelayedTouchSaysItCameFromElsewhere(t *testing.T) {
	a := hookAlert()
	a.Unmapped.Detail = "GET /api/v2/x ua=curl/8.5.0 via=relay via=credential-header"
	a.SrcEndpoint.IP = "198.51.100.7"
	_, body := NotificationText(a)
	if !strings.Contains(body, "off this machine (198.51.100.7)") {
		t.Fatalf("body %q", body)
	}
	_, local := NotificationText(hookAlert())
	if strings.Contains(local, "off this machine") {
		t.Fatalf("a local touch said elsewhere: %q", local)
	}
}
