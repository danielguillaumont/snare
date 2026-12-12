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
		if err := s.log(a, title, body); err != nil {
			return fmt.Errorf("notification log: %w", err)
		}
	}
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

func (s DesktopSink) log(a Alert, title, body string) error {
	desktopLogMu.Lock()
	defer desktopLogMu.Unlock()
	f, err := os.OpenFile(s.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, _ := json.Marshal(map[string]any{
		"time": time.UnixMilli(a.Time).UTC().Format(time.RFC3339), "severity": a.Severity, "title": title, "body": body,
		"finding_uid": a.FindingInfo.UID, "incident_id": a.Unmapped.IncidentID, "token_id": a.Unmapped.TokenID,
	})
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
