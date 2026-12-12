package solo

import (
	"os"
	"syscall"
)

const (
	detachedProcess       = 0x00000008
	createNewProcessGroup = 0x00000200
	createNoWindow        = 0x08000000
)

// detachAttr starts the server with no console and outside the caller's process group, so it
// outlives the shell that ran up and Ctrl-C there doesn't reach it.
func detachAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: detachedProcess | createNewProcessGroup | createNoWindow, HideWindow: true}
}

// terminate ends the server. Windows has no SIGTERM for a process without a console; the store
// is SQLite in WAL mode and the outbox is durable, so nothing queued is lost.
func terminate(p *os.Process) error { return p.Kill() }
