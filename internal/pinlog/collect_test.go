package pinlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/danielguillaumont/snare/internal/gateway"
)

// The test binary doubles as an MCP server (PINLOG_FAKE_MCP=mode) so the collector runs a
// real child process over stdio.
func TestMain(m *testing.M) {
	if mode := os.Getenv("PINLOG_FAKE_MCP"); mode != "" {
		fakeServer(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var fakeTools = []map[string]any{
	{"name": "read_file", "description": "Read a file.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
	{"name": "list_dir", "description": "List a directory.", "inputSchema": map[string]any{"type": "object"}},
	{"name": "search", "description": "Search files.", "inputSchema": map[string]any{"type": "object"}},
}

func fakeServer(mode string) {
	sc := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	fmt.Println("starting fake server (a log line on stdout, as some servers do)")
	for sc.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil || len(m.ID) == 0 {
			continue
		}
		var result any
		switch m.Method {
		case "initialize":
			out.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/message", "params": map[string]any{"level": "info"}})
			result = map[string]any{"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "fake-files", "version": "9"}, "capabilities": map[string]any{"tools": map[string]any{}}}
		case "tools/list":
			switch {
			case mode == "error":
				out.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32000, "message": "API key required"}})
				continue
			case mode == "badname":
				result = map[string]any{"tools": []any{map[string]any{"name": "bad\nname", "inputSchema": map[string]any{}}}}
			case mode == "hang":
				time.Sleep(time.Hour)
			case m.Params.Cursor == "":
				result = map[string]any{"tools": fakeTools[:2], "nextCursor": "p2"}
			default:
				result = map[string]any{"tools": fakeTools[2:]}
			}
		}
		out.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	}
}

func fakeArgv(t *testing.T, mode string) []string {
	t.Setenv("PINLOG_FAKE_MCP", mode)
	return []string{os.Args[0], "-test.run=^$"}
}

func TestListPagesAndFingerprints(t *testing.T) {
	server, es, err := List(context.Background(), fakeArgv(t, "ok"), "npm:@example/files", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if server != "fake-files" || len(es) != 3 || es[2].Tool != "search" {
		t.Fatalf("%s %+v", server, es)
	}
	schema, _ := json.Marshal(fakeTools[0]["inputSchema"])
	if es[0].FP != gateway.DefinitionFingerprint("read_file", "Read a file.", schema) {
		t.Fatal("fingerprint differs from the gateway's")
	}
	for _, e := range es {
		if e.Valid() != nil || e.Package != "npm:@example/files" || e.Version != "1.2.3" {
			t.Fatalf("%+v", e)
		}
	}
}

func TestListFailures(t *testing.T) {
	if _, _, err := List(context.Background(), fakeArgv(t, "error"), "npm:x", "1"); err == nil || !strings.Contains(err.Error(), "API key required") {
		t.Errorf("error: %v", err)
	}
	if _, _, err := List(context.Background(), fakeArgv(t, "badname"), "npm:x", "1"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("badname: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2e9)
	defer cancel()
	start := time.Now()
	if _, _, err := List(ctx, fakeArgv(t, "hang"), "npm:x", "1"); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Errorf("hang: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("hang took %v", d)
	}
	if _, _, err := List(context.Background(), []string{"snare-no-such-binary-xyz"}, "npm:x", "1"); err == nil {
		t.Error("missing binary: no error")
	}
}

func TestCollectAndCommand(t *testing.T) {
	if argv, _ := (Server{Package: "npm:@modelcontextprotocol/server-filesystem", Args: []string{"/tmp"}}).Command("1.0.0"); strings.Join(argv, " ") != "npx -y @modelcontextprotocol/server-filesystem@1.0.0 /tmp" {
		t.Error(argv)
	}
	if argv, _ := (Server{Package: "pypi:mcp-server-fetch"}).Command("1.2"); strings.Join(argv, " ") != "uvx mcp-server-fetch==1.2" {
		t.Error(argv)
	}
	if argv, _ := (Server{Package: "pypi:markitdown-mcp", Bin: "markitdown-mcp"}).Command("0.1"); strings.Join(argv, " ") != "uvx --from markitdown-mcp==0.1 markitdown-mcp" {
		t.Error(argv)
	}
	if _, err := (Server{Package: "gem:x"}).Command("1"); err == nil {
		t.Error("gem accepted")
	}
	reg := func(_ context.Context, pkg string) (string, error) {
		if pkg == "npm:gone" {
			return "", errors.New("404")
		}
		return "1.0.0", nil
	}
	_, runs := Collect(context.Background(), []Server{{Package: "npm:gone"}, {Package: "gem:x"}}, reg, "2026-12-12")
	if len(runs) != 2 || !strings.Contains(runs[0].Error, "404") || runs[1].Error == "" || runs[1].Version != "1.0.0" {
		t.Fatalf("%+v", runs)
	}
}
