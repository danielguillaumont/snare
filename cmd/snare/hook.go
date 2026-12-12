package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/danielguillaumont/snare/internal/clientcfg"
	"github.com/danielguillaumont/snare/internal/gateway"
)

// maxHookPayload bounds what a hook run reads from stdin. A tool result bigger than this is
// truncated, not rejected: the call goes ahead either way.
const maxHookPayload = 16 << 20

// hookCmd is snare hook (docs/M18-agent-hooks.md): run as an agent's PreToolUse/PostToolUse
// hook, or install it into a Claude Code settings file.
func hookCmd(args []string) error {
	if len(args) > 0 && args[0] == "install" {
		return hookInstallCmd(args[1:], os.Stdout)
	}
	os.Exit(runHook(args, os.Stdin, os.Stderr))
	return nil
}

// runHook handles one hook event and returns the exit code: 2 blocks the tool call (the
// reason goes to stderr, which the agent sees), 0 lets it go ahead. It prints nothing to
// stdout, and every failure is a 0: a broken Snare never stops anyone's work (§2.2).
func runHook(args []string, stdin io.Reader, stderr io.Writer) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "hook config written by snare plant hook")
	verbose := fs.Bool("v", false, "log to stderr (the agent may show it)")
	if fs.Parse(args) != nil || *config == "" {
		fmt.Fprintln(stderr, "usage of snare hook (run by the agent, event JSON on stdin):")
		fs.SetOutput(stderr)
		fs.PrintDefaults()
		return 0
	}
	cfg, err := gateway.LoadHookConfig(*config)
	if err != nil {
		fmt.Fprintln(stderr, "snare hook:", err, "(call allowed)")
		return 0
	}
	payload, err := io.ReadAll(io.LimitReader(stdin, maxHookPayload))
	if err != nil {
		return 0
	}
	h := &gateway.Hook{Cfg: cfg}
	if *verbose {
		h.Log = slog.New(slog.NewTextHandler(stderr, nil))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if v := h.Handle(ctx, payload); v.Block {
		fmt.Fprintln(stderr, v.Reason)
		return 2
	}
	return 0
}

// hookInstallCmd adds Snare's hook to a Claude Code settings file, or removes it with -undo.
func hookInstallCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("hook install", flag.ExitOnError)
	settings := fs.String("settings", "", "Claude Code settings file (default ~/.claude/settings.json)")
	config := fs.String("config", "", "hook config written by snare plant hook")
	undo := fs.Bool("undo", false, "remove Snare's hook entries")
	_ = fs.Parse(args)
	if *settings == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return errors.New("no home directory: pass -settings")
		}
		*settings = filepath.Join(home, ".claude", "settings.json")
	}
	if *undo {
		n, err := uninstallHook(*settings, out)
		if err == nil && n == 0 {
			fmt.Fprintf(out, "%s: no Snare hook entries\n", *settings)
		}
		return err
	}
	if *config == "" {
		return errors.New("hook install needs -config (from snare plant hook)")
	}
	abs, err := filepath.Abs(*config)
	if err != nil {
		return err
	}
	if _, err := gateway.LoadHookConfig(abs); err != nil {
		return err
	}
	snare, err := os.Executable()
	if err != nil {
		return err
	}
	return installHook(*settings, snare, abs, out)
}

// installHook writes Snare's hook entries into a settings file, backing it up first.
func installHook(settings, snare, config string, out io.Writer) error {
	orig, err := os.ReadFile(settings)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, changed, err := clientcfg.InstallHooks(orig, clientcfg.HookCommand(snare, config))
	if err != nil {
		return fmt.Errorf("%s: %w", settings, err)
	}
	if !changed {
		fmt.Fprintf(out, "%s: Snare hook already installed\n", settings)
		return nil
	}
	if err := writeSettings(settings, orig, b, out); err != nil {
		return err
	}
	fmt.Fprintln(out, "Claude Code loads hooks when a session starts: restart running sessions.")
	return nil
}

func uninstallHook(settings string, out io.Writer) (int, error) {
	orig, err := os.ReadFile(settings)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	b, n, err := clientcfg.UninstallHooks(orig)
	if err != nil || n == 0 {
		return 0, err
	}
	return n, writeSettings(settings, orig, b, out)
}

// writeSettings backs up the old file (if there was one) and writes the new one.
func writeSettings(path string, orig, b []byte, out io.Writer) error {
	if orig != nil {
		backup := path + ".snare-backup-" + time.Now().UTC().Format("20060102T150405Z")
		if err := os.WriteFile(backup, orig, 0o600); err != nil {
			return fmt.Errorf("backup: %w", err)
		}
		if err := writeKeepingMode(path, b); err != nil {
			return err
		}
		fmt.Fprintf(out, "updated %s (backup: %s)\n", path, backup)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "created %s\n", path)
	return nil
}
