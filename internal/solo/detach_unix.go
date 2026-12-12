//go:build !windows

package solo

import (
	"os"
	"syscall"
)

// detachAttr starts the server in its own session, so it outlives the shell that ran up.
func detachAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// terminate asks the server to shut down cleanly (it handles SIGTERM).
func terminate(p *os.Process) error { return p.Signal(syscall.SIGTERM) }
