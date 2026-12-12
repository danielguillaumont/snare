package solo

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// StartDetached starts snare serve -env as a background process that outlives this one
// (-no-service). Its output goes to the server log.
func StartDetached(exe string, p Paths) error {
	logf, err := os.OpenFile(p.ServerLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(exe, "serve", "-env", p.Env)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = detachAttr()
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// Healthy reports whether the admin API at adminURL answers its health check.
func Healthy(ctx context.Context, adminURL string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", adminURL+"/healthz", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// WaitDown waits until the admin API stops answering, up to timeout.
func WaitDown(ctx context.Context, adminURL string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !Healthy(ctx, adminURL) {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// WaitHealthy polls Healthy until it answers or the timeout passes.
func WaitHealthy(ctx context.Context, adminURL string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if Healthy(ctx, adminURL) {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// WritePID records this process as the solo server.
func WritePID(path string) error {
	return os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
}

// StopPID ends the process in the PID file, if there is one, and removes the file. Callers
// check the server answers at its address first, so a stale PID reused by another program is
// not what they kill.
func StopPID(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	defer os.Remove(path)
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return terminate(p) == nil
}
