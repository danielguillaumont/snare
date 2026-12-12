package solo

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Service is the per-user background service that runs snare serve -env (docs/M19-solo-mode.md
// §2): a systemd user unit, a launchd agent or a Task Scheduler task.
type Service struct {
	GOOS  string
	Exe   string // absolute path of snare
	Paths Paths
	Home  string
	User  string // Windows: DOMAIN\user the logon task runs as
	UID   int    // macOS: for the gui/<uid> launchd domain
	// Run runs a service-manager command. Tests replace it.
	Run func(name string, args ...string) error
}

const (
	unitName  = "snare.service"
	plistName = "dev.snare.solo"
	taskName  = "Snare"
)

// File is where the service definition goes. Windows keeps a copy of the task XML in the
// state directory; Task Scheduler holds the real one.
func (s Service) File() string {
	switch s.GOOS {
	case "linux":
		return filepath.Join(s.Home, ".config", "systemd", "user", unitName)
	case "darwin":
		return filepath.Join(s.Home, "Library", "LaunchAgents", plistName+".plist")
	case "windows":
		return filepath.Join(s.Paths.Dir, "snare-task.xml")
	}
	return ""
}

// Definition is the service definition's content.
func (s Service) Definition() ([]byte, error) {
	switch s.GOOS {
	case "linux":
		return []byte(fmt.Sprintf(`[Unit]
Description=Snare tripwires, solo mode (docs/M19-solo-mode.md)

[Service]
ExecStart=%s serve -env %s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, systemdQuote(s.Exe), systemdQuote(s.Paths.Env))), nil
	case "darwin":
		var b bytes.Buffer
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + plistName + `</string>
  <key>ProgramArguments</key>
  <array>
`)
		for _, a := range []string{s.Exe, "serve", "-env", s.Paths.Env} {
			b.WriteString("    <string>" + xmlText(a) + "</string>\n")
		}
		b.WriteString(`  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardOutPath</key><string>` + xmlText(s.Paths.ServerLog) + `</string>
  <key>StandardErrorPath</key><string>` + xmlText(s.Paths.ServerLog) + `</string>
</dict>
</plist>
`)
		return b.Bytes(), nil
	case "windows":
		if s.User == "" {
			return nil, errors.New("windows task: no user")
		}
		// conhost --headless runs the console program with no window.
		args := "--headless " + winQuote(s.Exe) + " serve -env " + winQuote(s.Paths.Env)
		x := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Snare tripwires, solo mode (docs/M19-solo-mode.md)</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>` + xmlText(s.User) + `</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>` + xmlText(s.User) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>conhost.exe</Command><Arguments>` + xmlText(args) + `</Arguments></Exec></Actions>
</Task>
`
		return utf16LE(x), nil
	}
	return nil, fmt.Errorf("no background service on %s: use -no-service", s.GOOS)
}

// Install writes the definition and registers and starts the service.
func (s Service) Install() error {
	def, err := s.Definition()
	if err != nil {
		return err
	}
	f := s.File()
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(f, def, 0o600); err != nil {
		return err
	}
	switch s.GOOS {
	case "linux":
		if err := s.Run("systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		return s.Run("systemctl", "--user", "enable", "--now", unitName)
	case "darwin":
		_ = s.Run("launchctl", "bootout", s.domain()+"/"+plistName) // a previous version, if loaded
		return s.Run("launchctl", "bootstrap", s.domain(), f)
	default:
		if err := s.Run("schtasks", "/Create", "/F", "/TN", taskName, "/XML", f); err != nil {
			return err
		}
		return s.Run("schtasks", "/Run", "/TN", taskName)
	}
}

// Uninstall stops and unregisters the service and removes its definition. Missing pieces are
// not errors: down must work on a half-installed machine.
func (s Service) Uninstall() {
	switch s.GOOS {
	case "linux":
		_ = s.Run("systemctl", "--user", "disable", "--now", unitName)
		os.Remove(s.File())
		_ = s.Run("systemctl", "--user", "daemon-reload")
	case "darwin":
		_ = s.Run("launchctl", "bootout", s.domain()+"/"+plistName)
		os.Remove(s.File())
	case "windows":
		_ = s.Run("schtasks", "/End", "/TN", taskName)
		_ = s.Run("schtasks", "/Delete", "/F", "/TN", taskName)
		os.Remove(s.File())
	}
}

func (s Service) domain() string { return "gui/" + strconv.Itoa(s.UID) }

// RunCommand runs a command and returns its output in the error when it fails.
func RunCommand(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// systemdQuote quotes one ExecStart word: double quotes, with \ and " escaped, and % doubled
// (systemd expands specifiers in ExecStart).
func systemdQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "%", "%%")
	return `"` + s + `"`
}

// winQuote quotes one argument for a Windows command line (CommandLineToArgvW rules):
// Windows paths can't contain ", so wrapping is enough, but a trailing backslash would escape
// the closing quote and is doubled.
func winQuote(s string) string {
	if strings.HasSuffix(s, `\`) {
		s += `\`
	}
	return `"` + s + `"`
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// utf16LE encodes s as UTF-16 little-endian with a BOM, which schtasks /XML reads reliably.
func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(strings.ReplaceAll(s, "\n", "\r\n")))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}
