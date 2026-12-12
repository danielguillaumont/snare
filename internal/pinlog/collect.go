package pinlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
)

// Server is one entry of pinlog/servers.json.
type Server struct {
	Package string   `json:"package"`        // npm:name or pypi:name
	Bin     string   `json:"bin,omitempty"`  // pypi: the command, when it isn't the package name
	Args    []string `json:"args,omitempty"` // what the server needs just to start; never credentials
}

// Run is one server's outcome in one collection: runs.jsonl.
type Run struct {
	Date    string `json:"date"`
	Package string `json:"package"`
	Version string `json:"version,omitempty"`
	Server  string `json:"server,omitempty"`
	Tools   int    `json:"tools"`
	Error   string `json:"error,omitempty"`
}

// Limits on what one server may return (docs/M22-pin-log.md §2.2).
const (
	CollectTimeout = 90 * time.Second
	maxTools       = 500
	maxLine        = 4 << 20
)

// Registry resolves a package's latest version.
type Registry func(ctx context.Context, pkg string) (string, error)

// PublicRegistry asks npm or PyPI.
func PublicRegistry(hc *http.Client) Registry {
	return func(ctx context.Context, pkg string) (string, error) {
		eco, name, _ := strings.Cut(pkg, ":")
		var u string
		switch eco {
		case "npm":
			u = "https://registry.npmjs.org/" + strings.Replace(url.PathEscape(name), "%40", "@", 1) + "/latest"
		case "pypi":
			u = "https://pypi.org/pypi/" + url.PathEscape(name) + "/json"
		default:
			return "", fmt.Errorf("package %q: want npm: or pypi:", pkg)
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		resp, err := hc.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("%s: %s", u, resp.Status)
		}
		var v struct {
			Version string `json:"version"`
			Info    struct {
				Version string `json:"version"`
			} `json:"info"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&v); err != nil {
			return "", err
		}
		if v.Version == "" {
			v.Version = v.Info.Version
		}
		if !reVersion.MatchString(v.Version) {
			return "", fmt.Errorf("%s: version %q", pkg, v.Version)
		}
		return v.Version, nil
	}
}

// Command is how a server is started for collection.
func (s Server) Command(version string) ([]string, error) {
	eco, name, _ := strings.Cut(s.Package, ":")
	switch eco {
	case "npm":
		return append([]string{"npx", "-y", name + "@" + version}, s.Args...), nil
	case "pypi":
		if s.Bin != "" {
			return append([]string{"uvx", "--from", name + "==" + version, s.Bin}, s.Args...), nil
		}
		return append([]string{"uvx", name + "==" + version}, s.Args...), nil
	}
	return nil, fmt.Errorf("package %q: want npm: or pypi:", s.Package)
}

// List starts a server, completes the MCP handshake and lists every tool, returning the
// server's reported name and one entry per tool.
func List(ctx context.Context, argv []string, pkg, version string) (string, []Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, CollectTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", nil, err
	}
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	defer func() { stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		for sc.Scan() {
			select {
			case lines <- append([]byte(nil), sc.Bytes()...):
			case <-ctx.Done():
				return
			}
		}
	}()
	send := func(v any) error {
		b, _ := json.Marshal(v)
		_, err := stdin.Write(append(b, '\n'))
		return err
	}
	call := func(id int, method string, params any) (json.RawMessage, error) {
		if err := send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
			return nil, err
		}
		for {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("%s: %w", method, ctx.Err())
			case line, ok := <-lines:
				if !ok {
					return nil, fmt.Errorf("%s: server exited", method)
				}
				var m struct {
					ID     json.RawMessage `json:"id"`
					Result json.RawMessage `json:"result"`
					Error  *struct {
						Message string `json:"message"`
					} `json:"error"`
				}
				if json.Unmarshal(line, &m) != nil || string(m.ID) != fmt.Sprint(id) {
					continue // logs, notifications, server requests
				}
				if m.Error != nil {
					return nil, fmt.Errorf("%s: %s", method, m.Error.Message)
				}
				return m.Result, nil
			}
		}
	}
	res, err := call(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "snare-pinlog", "version": "1"}})
	if err != nil {
		return "", nil, err
	}
	var init struct {
		ServerInfo struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	_ = json.Unmarshal(res, &init)
	server := init.ServerInfo.Name
	if err := send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return "", nil, err
	}
	var out []Entry
	cursor := ""
	for id := 2; ; id++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := call(id, "tools/list", params)
		if err != nil {
			return server, nil, err
		}
		var page struct {
			Tools []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &page); err != nil {
			return server, nil, fmt.Errorf("tools/list: %w", err)
		}
		for _, t := range page.Tools {
			out = append(out, Entry{Server: server, Package: pkg, Version: version, Tool: t.Name,
				FP: gateway.DefinitionFingerprint(t.Name, t.Description, t.InputSchema)})
			if len(out) > maxTools {
				return server, nil, fmt.Errorf("more than %d tools", maxTools)
			}
		}
		if page.NextCursor == "" || id > 50 {
			break
		}
		cursor = page.NextCursor
	}
	for _, e := range out {
		if err := e.Valid(); err != nil {
			return server, nil, fmt.Errorf("refused: %w", err)
		}
	}
	if len(out) == 0 {
		return server, nil, errors.New("no tools listed")
	}
	return server, out, nil
}

// Collect lists every server once: the observations, and one run record per server.
func Collect(ctx context.Context, servers []Server, reg Registry, day string) ([]Entry, []Run) {
	var all []Entry
	var runs []Run
	for _, s := range servers {
		r := Run{Date: day, Package: s.Package}
		v, err := reg(ctx, s.Package)
		if err != nil {
			r.Error = "version: " + err.Error()
			runs = append(runs, r)
			continue
		}
		r.Version = v
		argv, err := s.Command(v)
		if err == nil {
			var es []Entry
			r.Server, es, err = List(ctx, argv, s.Package, v)
			all = append(all, es...)
			r.Tools = len(es)
		}
		if err != nil {
			r.Error = err.Error()
			if len(r.Error) > 300 {
				r.Error = r.Error[:300]
			}
		}
		runs = append(runs, r)
	}
	return all, runs
}
