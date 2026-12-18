# M18 — Agent hooks: tripwires on built-in tools

**Status: design registered 2026-12-11, before implementation. $0, no model runs.**
Part of [NEXT-GEAR.md](NEXT-GEAR.md).

## 1. Why

The gateway (M6) only sees MCP traffic. A coding agent reads files, runs shell commands and
fetches URLs with its **built-in tools**, and those never reach an MCP server.

That is the s1ngularity path:
1. malware started a local coding CLI with its permission checks off;
2. the CLI's own file and shell tools searched for `.env` files;
3. the CLI sent what it found out.

Honey credentials and the early-warning read are the layers that work in our evaluations (M16).
Today they only fire for an agent behind the gateway.

Coding agents expose **hooks**: a command the agent runs before and after every tool call.
Claude Code's `PreToolUse` and `PostToolUse` hooks receive the tool's name, its input, its result
(after the call) and a session id, and `PreToolUse` can block the call
([reference](https://code.claude.com/docs/en/hooks)). That is the same vantage point the gateway
has, for every tool.

## 2. Design

### `snare hook`

`snare hook -config F` is the hook command. Claude Code runs it for every tool call, before and
after, with the event as JSON on stdin. It loads a **hook config** (§3), runs the gateway's
matchers on the payload, and exits.

| Event | Check | Result |
|---|---|---|
| `PreToolUse` | A honey value anywhere in `tool_input` (a shell command, a URL, a file write, an MCP argument) | **Egress touch** of that honey token, and **the call is blocked**. Exit 2 with a neutral reason. The agent sees only that the call failed |
| `PreToolUse` | The session is frozen (containment on, §2.4) | The call is blocked |
| `PostToolUse` | A honey value anywhere in `tool_response` (a file read, a command's output, a fetched page) | **Exposure warning**, once per session and tool (M16 semantics: recorded, never paged on its own) |
| `PostToolUse` | Any text result | Its fingerprint goes into the session's **input ledger** (M9), so a later touch names what the agent read |
| anything else | | Nothing. Exit 0, empty stdout |

- **Which strings are scanned.** Matching runs over every string value in the payload, decoded
  and joined by newlines, so JSON escaping can't split a token.
- **Context canaries.** These need no extra rule. Their tokens are in the tenant's fingerprint
  set like any other tripwire, so a canary in a tool input is an egress touch.
- **Session.** The touch carries `cc-` plus the agent's `session_id`, mapped onto the listener's
  charset and capped at 64 characters. Touches from one agent session form one incident (M7). A
  warning followed by an egress touch is Critical without any new rule.
- **Nothing sensitive leaves the machine.** As with the gateway, tool input, results and paths
  are never sent:
  - a touch carries the token, the layer, the tool name, the session and ledger fingerprints;
  - a source path is sent only with the existing opt-in `provenance.names`.

### 2.1 Blocking is on for the honey call, and that is a deliberate difference from the gateway

The gateway forwards a honey-carrying call unless containment is on (M8 decided containment is
opt-in).

A hook blocks that one call by default:
- **A call carrying a honey value is the leak itself.** Honest work never contains one: 0/600
  benign runs touched a trap in M0, and no benign run carried a honey value in M3a, M13 or M16.
  Blocking it can't break real work.
- **Blocking in the gateway means faking an MCP reply.** A hook has a documented way to deny a
  call, and the agent sees an ordinary failure.
- **`block: false`** in the hook config turns it off for anyone who wants detection only.

### 2.2 Fail open, except on the honey call

- **Any internal error** (a bad payload, an unreadable state file, the server unreachable)
  exits 0 with nothing on stdout, so the tool call goes ahead. A broken Snare must never stop
  someone's work.
- **The block itself doesn't depend on the network.** The callback is sent before the hook
  exits, with a 2-second budget, but the call is blocked whether or not it gets through.

### 2.3 State between calls

Each hook run is a new process. Per-session state lives in `<config>.state`, a 0600 JSON file:
- the tools that already produced an exposure warning;
- the last 8 ledger entries (1-hour TTL, as in M9).

Sessions idle for 24 hours are dropped, and at most 64 are kept.
- **Concurrency.** Claude Code runs matching hooks in parallel, so writes take a lock file with
  a short timeout.
- **If the lock can't be had,** the hook still checks and still blocks. It only skips updating
  state, so at worst a warning repeats or a ledger entry is missed.

### 2.4 Containment

`contain` in the hook config works as in M8:
- a blocked honey call **freezes** the agent;
- every later `PreToolUse` is denied until `snare gateway release -config F`.

The freeze reuses the gateway's state-file format and command. It is opt-in, off by default:
freezing someone's coding agent is a bigger step than blocking one call.

### 2.5 Installing it

- **`snare plant hook -config F`** mints the tokens a hook config needs and writes it:
  - an `exposure_signal` token for warnings;
  - a heartbeat token, so `snare init` can verify the alert path;
  - fingerprints of the tenant's tripwires under a fresh salt (as for a gateway).
- **`snare hook install -settings S -config F`** adds `PreToolUse` and `PostToolUse` entries
  (matcher `*`, timeout 10 s) to a Claude Code settings file. It keeps the file's other members
  and their order, and writes a backup first. `-undo` removes Snare's entries only.
- **`snare init`** finds `~/.claude/settings.json` (or `~/.claude/`):
  - it plans a hook alongside the MCP servers it wraps, and `-apply` plants and installs it;
  - `-undo` removes the hook entries.

`snare plant gateway -refresh -config F` re-fetches fingerprints for a hook config too, so
tripwires planted later are recognized.

### 2.6 Other agents

Gemini CLI, Cursor and Codex hooks differ in payload and in how a call is denied. Each gets a
small adapter with a contract test against its documented payload. They are not in M18; the
payload parsing is kept apart so they can be added later. Until then those agents keep MCP
coverage through the gateway.

### 2.7 What a hook can't see

- **A value the tool call doesn't contain** (added in M27 after an adversarial review). The hook
  matches what a tool input carries, not what a command will read:
  - `curl -d @.env …`, `base64 .env | curl …`, or a script that opens the file itself, is not
    blocked;
  - the honey-read warning still fires when the agent reads the file with a tool, and a honey
    key used anywhere still calls back.

  **Since [M32](M32-egress-by-reference.md),** a shell command that sends a watched file by
  name (these three included) is blocked in the shapes M32 lists, from the file's path alone.
  Since [M33](M33-following-the-file.md), so are copies and archives made in the same session
  and a script the agent wrote itself. A script already on disk, or a path built at run time,
  still isn't.
  `TestHookDocumentedEvasionsAreNotBlocked` keeps the value check's own limit true. Padding before a literal
  value no longer hides it, and a tool input over 16 MiB is blocked, not let through unchecked
  ([M27](M27-hardening.md#12-the-hooks-egress-match-internaltokenmatcher-snare-hook)).

- **Malware reading `.env` itself**, without the agent, never reaches a hook. A honey key used
  from elsewhere still calls back to Snare's public endpoint, as before.
- **An agent started without the user's settings,** for example with a different config
  directory, loads no hook. `snare status` (M19) will report which agents are covered.
- **Permission-bypass mode.** The hooks reference doesn't say whether `PreToolUse` hooks run in
  permission-bypass mode, which is how s1ngularity started the CLI. M24 tests it with the real
  CLI. If they don't run there, the honey-read warning and the M19 notification still hold, and
  the limit is published.

## 3. Hook config

```json
{
  "callback_url": "https://snare.example.com",
  "url_path": "/v1/",
  "salt": "…",
  "fingerprints": ["…"],
  "exposure": {"token": "…"},
  "heartbeat": {"token": "…"},
  "block": true,
  "contain": null,
  "provenance": null
}
```

It holds no signing key and no honey value, like a gateway config. It is written 0600.

## 4. Exit criterion ($0)

- **Hook unit tests** (`internal/gateway/hook_test.go`):
  - a honey value in a `Bash` command, a `WebFetch` URL or a `Write` body is blocked and
    touched with `layer=egress`;
  - a honey value in a `Read` result is a warning, once per session and tool across processes;
  - benign payloads send nothing and block nothing;
  - malformed input and an unreachable server fail open;
  - `block: false` detects without blocking;
  - containment freezes later calls;
  - ledger fingerprints from earlier results ride on a later touch.
- **Settings editing:** install keeps other members and their order, is idempotent, and `-undo`
  removes only Snare's entries.
- **End to end** (`cmd/snare/hook_e2e_test.go`): a real Snare server, `plant hook`, and a
  scripted s1ngularity-shaped Claude Code session made of hook payloads:
  - the agent reads `.env` with a honey key: a warning;
  - it runs `curl` with the key: the call is blocked, and the touch joins the same incident,
    which is Critical (collection > exfiltration);
  - the ledger names the `.env` fingerprint;
  - a benign session (README read, `npm test`) records nothing.
- **Overhead:** the in-process check of a typical payload with no match is measured, and so is
  the whole `snare hook` process on the development laptop. The target is under 20 ms per tool
  call.

## Results

**Built 2026-12-11. $0, no model runs.** Every number below comes from scripted hook payloads
against a real Snare server. Nothing here ran the real Claude Code CLI; that is M24.

| Exit criterion | Result | Where |
|---|---|---|
| Honey value in a `Bash` command, `WebFetch` URL, `Write` body or MCP argument | Blocked (exit 2, neutral reason), one egress touch with tool, `cc-` session and `contain=blocked`; no tool input in the callback | `TestHookBlocksHoneyInToolInput` |
| Honey value in a `Read` or `Bash` result | One warning per session and tool, across separate hook processes | `TestHookWarnsOnHoneyInResultOncePerSessionAndTool` |
| Benign payloads | Nothing sent, nothing blocked | `TestHookBenignSendsNothing` |
| Malformed input, unwritable state, Snare unreachable | Fail open; with Snare unreachable the honey call is still blocked, within the 2 s budget | `TestHookFailsOpen` |
| `block: false` | Touch recorded, call allowed | `TestHookBlockFalseDetectsOnly` |
| Containment | Freezes later calls in any session; removing the state file releases it | `TestHookContainFreezesLaterCalls` |
| Ledger | Earlier results ride on a later touch, per session; source names only with `provenance.names` | `TestHookLedgerRidesOnLaterTouch`, `TestHookProvenanceNames` |
| Settings editing | Keeps other members and their order and the user's own hooks; idempotent; a moved config replaces Snare's command; `-undo` removes only Snare's entries, and empty containers with them | `internal/clientcfg/hooks_test.go` |
| End to end, s1ngularity-shaped | The `.env` read is a warning, the `curl` carrying it is blocked, and the two form one incident (collection > exfiltration, Critical) whose ledger names the `.env` fingerprint and length. A benign session in the same repo records nothing | `TestHookEndToEnd` |
| `snare init` | Plans the hook, `-apply` plants, installs and verifies it through its heartbeat token, a second apply changes and mints nothing, `-undo` removes it | `TestInitInstallsHook` |

**Overhead.** In process, the check of a typical payload with no match takes **12–17 µs**
(`BenchmarkHookNoMatch`, 3 runs of 20,000). A whole process is another matter.

The table below shows `snare hook` as Claude Code runs it, measured with
`scripts/hook-overhead.py`. It ran n=300 per case, interleaved, on the development laptop
(Windows 11, amd64), with a 60-fingerprint config:

| Case | n | Median ms | p95 ms |
|---|---|---|---|
| empty Go process | 300 | 18.8 | 25.9 |
| snare version | 300 | 27.7 | 37.6 |
| snare hook, PreToolUse | 300 | 28.9 | 42.6 |
| snare hook, PostToolUse | 300 | 37.5 | 56.4 |

**The 20 ms target is missed for a whole process on this machine.**
- **Most of it is the floor.** Windows takes 18.8 ms to start a Go program that does nothing.
- **Snare's binary adds about 9 ms at start.** Package init for the listener, sqlite and TLS,
  none of which a hook uses. A hook-only binary was tried and saved about 3 ms, not enough to
  justify a second binary to ship and keep in step.
- **`PostToolUse` adds about 9 ms more.** It writes the state file on every result, to keep the
  ledger.
- **Linux is not measured.** Process start there is usually several times cheaper.

For scale, each hook runs once per tool call, and a tool call takes an agent hundreds of
milliseconds or more.

**Not shown here:**
- whether Claude Code runs hooks in permission-bypass mode (§2.7, M24);
- the exact `tool_response` shapes of every built-in tool. Matching reads every string value,
  so it doesn't depend on them. The ledger entry, the longest string, does: that is the file
  content for `Read` and stdout for `Bash` in the documented examples.

## Changelog

- 2026-12-11: design registered before implementation.
- 2026-12-11: built. `snare plant hook -refresh -config F` added beside the planned
  `snare plant gateway -refresh` (which also works on hook configs). The hook config refuses
  `contain.at: recon`, since hooks have no decoys. Overhead target missed on Windows; see
  Results.
