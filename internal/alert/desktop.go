package alert

// Desktop notifications for solo mode (docs/M19-solo-mode.md §2, Notifications).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DesktopSink shows each alert as a desktop notification and appends it to LogPath first, so
// there is a record when the desktop can't show it. Warnings never notify on their own.
//
// Alert text can carry attacker-influenced strings. It reaches the notifier only as whole argv
// entries (notify-send) or through the environment (osascript, PowerShell), never as part of
// a command line a shell or interpreter parses.
type DesktopSink struct {
	LogPath string
	GOOS    string // default runtime.GOOS
	// LogOnly records notifications without showing them (SNARE_NOTIFY=log: tests, servers).
	LogOnly bool
	run     func(*exec.Cmd) error
}

func (DesktopSink) Name() string { return "desktop" }

var desktopLogMu sync.Mutex

func (s DesktopSink) Send(ctx context.Context, a Alert) error {
	if a.Unmapped.Warning {
		return nil
	}
	title, body := NotificationText(a)
	if s.LogPath != "" {
		if err := s.log(map[string]any{
			"time": time.UnixMilli(a.Time).UTC().Format(time.RFC3339), "severity": a.Severity, "title": title, "body": body,
			"finding_uid": a.FindingInfo.UID, "incident_id": a.Unmapped.IncidentID, "token_id": a.Unmapped.TokenID,
		}); err != nil {
			return fmt.Errorf("notification log: %w", err)
		}
	}
	return s.show(ctx, title, body)
}

// Notice is a notification about Snare itself rather than a touch: it doesn't go through the
// outbox, so it isn't retried.
type Notice struct {
	Kind, Title, Body, TokenID string
}

// MuteNotice is sent when a tripwire is muted. Malware holding Snare's admin key could mute
// tripwires before using what it stole, so muting is never silent (docs/M19-solo-mode.md).
func MuteNotice(label, tokenID string) Notice {
	if label == "" {
		label = tokenID
	}
	return Notice{
		Kind:  "tripwire_muted",
		Title: truncate("Snare: a tripwire was muted — "+label, 120),
		Body: truncate("Touches on it are recorded but no longer alert. If you didn't mute it, something "+
			"holding Snare's admin key did. Unmute: snare tokens -enable "+tokenID, 300),
		TokenID: tokenID,
	}
}

// RelayDropNotice is sent when the relay dropped requests at its caps (docs/M27-hardening.md
// §2). A flood that fills the caps can hide a real hit, so drops are never silent.
func RelayDropNotice(n int64) Notice {
	return Notice{
		Kind:  "relay_dropped",
		Title: fmt.Sprintf("Snare: your relay dropped %d request(s)", n),
		Body: "It was at a cap (per day, per sender, or stored). A flood can hide a real hit; " +
			"snare status shows the relay. If this keeps happening, someone may be probing it.",
	}
}

// Notice logs n, then shows it like an alert.
func (s DesktopSink) Notice(ctx context.Context, n Notice) error {
	if s.LogPath != "" {
		if err := s.log(map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "kind": n.Kind,
			"title": n.Title, "body": n.Body, "token_id": n.TokenID}); err != nil {
			return fmt.Errorf("notification log: %w", err)
		}
	}
	return s.show(ctx, n.Title, n.Body)
}

func (s DesktopSink) show(ctx context.Context, title, body string) error {
	if s.LogOnly {
		return nil
	}
	goos := s.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	cmd, err := desktopCommand(goos, title, body)
	if err != nil {
		return err
	}
	run := s.run
	if run == nil {
		run = func(c *exec.Cmd) error {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			cc := exec.CommandContext(ctx, c.Path, c.Args[1:]...)
			cc.Env = c.Env
			if out, err := cc.CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %w: %s", c.Args[0], err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	return run(cmd)
}

func (s DesktopSink) log(rec map[string]any) error {
	desktopLogMu.Lock()
	defer desktopLogMu.Unlock()
	f, err := os.OpenFile(s.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, _ := json.Marshal(rec)
	_, err = f.Write(append(line, '\n'))
	return err
}

// NotificationText is the notification's title and body: severity and finding, then what
// was contained and where to look.
func NotificationText(a Alert) (title, body string) {
	title = truncate("Snare: "+a.Severity+" — "+a.FindingInfo.Title, 120)
	var b strings.Builder
	switch a.Unmapped.Containment {
	case "blocked":
		b.WriteString("The call was blocked; the value was not sent. ")
	case "frozen":
		b.WriteString("The agent is frozen until released. ")
	}
	if strings.Contains(a.Unmapped.Detail, " via=relay") { // docs/M25-relay.md §4
		b.WriteString("The touch came from off this machine (" + a.SrcEndpoint.IP + "), through your relay. ")
	}
	if a.Unmapped.CriticalBecause != "" {
		b.WriteString("Critical because " + a.Unmapped.CriticalBecause + ". ")
	}
	if a.Unmapped.IncidentID > 0 {
		fmt.Fprintf(&b, "Details: snare incidents -id %d", a.Unmapped.IncidentID)
	} else {
		b.WriteString("Details: snare events")
	}
	return title, truncate(b.String(), 300)
}

// macOS: AppleScript reads the text from the environment.
const osascriptNotify = `display notification (system attribute "SNARE_NOTIFY_BODY") with title (system attribute "SNARE_NOTIFY_TITLE")`

// Windows: a WinRT toast under PowerShell's app id, which Windows shows without registering an
// app. The text comes from the environment and is set as XML text nodes, never parsed.
const powershellNotify = `$ErrorActionPreference='Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
[void]$t.Item(0).AppendChild($x.CreateTextNode($env:SNARE_NOTIFY_TITLE))
[void]$t.Item(1).AppendChild($x.CreateTextNode($env:SNARE_NOTIFY_BODY))
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))`

// desktopCommand returns the notifier command for goos. Only Path, Args and Env are used.
func desktopCommand(goos, title, body string) (*exec.Cmd, error) {
	env := append(os.Environ(), "SNARE_NOTIFY_TITLE="+title, "SNARE_NOTIFY_BODY="+body)
	switch goos {
	case "linux", "freebsd", "openbsd", "netbsd":
		return &exec.Cmd{Path: lookPath("notify-send"), Args: []string{"notify-send", "-a", "Snare", "-u", "critical", "--", title, body}}, nil
	case "darwin":
		return &exec.Cmd{Path: lookPath("osascript"), Args: []string{"osascript", "-e", osascriptNotify}, Env: env}, nil
	case "windows":
		return &exec.Cmd{Path: lookPath("powershell.exe"), Args: []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", powershellNotify}, Env: env}, nil
	}
	return nil, errors.New("desktop notifications are not supported on " + goos)
}

func lookPath(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}
