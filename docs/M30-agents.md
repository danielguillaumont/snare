# M30: Snare in Cursor and Codex

**Status: built 2026-12-17. All six exit criteria met with the docs' payloads and scripted
sessions; not yet run in a real Cursor or Codex session ([Results](#results)). $0; no API
spend, no account.**

## 1. Why

Snare's hook (M18) and guard (M28) only run in Claude Code. Every check they make is
independent of the agent: a honey value in a tool input is blocked, a honey value in a tool
result is an exposure warning, and a tool call carrying one of the user's real secrets is
stopped. Only three things are Claude Code's:
- how the hook event is read;
- how the answer is written back;
- where the hook is installed.

A developer on Cursor or Codex gets the honey `.env` and the callback, but none of the
checks before a tool runs. M30 adds those two agents. It doesn't add new checks.

**Why these two:**
- They are among the most used coding agents.
- Both document a command hook that runs before a tool call, receives the call as JSON on
  stdin, and can block it.
- Agents with only a TypeScript plugin API (Amp, opencode, Cline's SDK) would need a shim
  inside the agent's own runtime, a different kind of work (§8).

## 2. What each agent offers

Read from the official docs on 2026-12-17. Both URLs redirect: Cursor's hook docs are now
served under Grok Build's name, and Codex's under learn.chatgpt.com.
- Cursor: <https://cursor.com/docs/agent/hooks>
- Codex: <https://developers.openai.com/codex/hooks>

| | Claude Code (today) | Cursor | Codex CLI |
|---|---|---|---|
| User-level config | `~/.claude/settings.json` | `~/.cursor/hooks.json` | `~/.codex/hooks.json` (or `[hooks]` in `config.toml`) |
| Event before a tool | `PreToolUse` | `preToolUse` (all tools), `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile` | `PreToolUse` |
| Event after a tool | `PostToolUse` (`tool_response`) | `postToolUse` (`tool_output`, a JSON string) | `PostToolUse` (`tool_response`) |
| Tool name and input | `tool_name`, `tool_input` | `tool_name`, `tool_input` on `preToolUse`; `command` on `beforeShellExecution`; `tool_input` as a JSON string on `beforeMCPExecution` | `tool_name`, `tool_input`, the same as Claude Code |
| Deny | exit 2, or `permissionDecision: "deny"` | exit 2, or `permission: "deny"` with `user_message` and `agent_message` | exit 2, or `permissionDecision: "deny"` |
| Ask the user | `permissionDecision: "ask"` | `permission: "ask"`, honoured on `beforeShellExecution` and `beforeMCPExecution` only; on `preToolUse` it is "accepted by the schema but not enforced" | **None.** `"ask"` makes the hook fail, and the tool call runs |
| Crash or timeout | Call proceeds | Call proceeds, unless the hook sets `failClosed` | `PreToolUse` errors and timeouts can let the tool run |
| Malformed answer | Ignored | **Blocks** the action (permission hooks) | Hook fails, the call proceeds |
| Not covered | — | User hooks don't run in Cursor's cloud agents. Web fetch isn't named among the tools, and isn't confirmed | Hosted tools such as `WebSearch`; direct calls from MCP Apps widgets |
| Several configs | All run | All run; deny beats ask, and ask beats allow, whatever the source | All run; a deny from any of them blocks |
| Before a hook runs | Nothing | Project hooks run only in trusted workspaces; user hooks always run | Every non-managed hook must be reviewed and trusted, by hash, in `/hooks`. A changed hook is skipped until it is trusted again |

What this means for Snare:
- **A project can't switch Snare off.** In both agents, a repository's own hook config adds
  hooks; it doesn't replace or disable the user's. This is checked again in §7 (fixture tests),
  and in the hand check.
- **"Ask" is partial in Cursor and absent in Codex** (§4).
- **Codex needs one step from the user:** trusting the hook in `/hooks`. Until that is done,
  Codex skips the hook, and nothing tells Snare (§5).

## 3. Design: one core, an adapter per agent

`snare hook -agent cursor|codex|claude` (default `claude`, so existing installs don't change).
Each adapter has two functions:
- **Read:** the agent's event becomes the event the core already handles:
  - before or after;
  - tool name and input strings;
  - result strings;
  - session id;
  - whether the agent can ask.
- **Write:** the core's verdict (allow, ask, deny, with a reason) becomes the agent's answer:
  - JSON on stdout;
  - an exit code;
  - for Cursor, a `user_message` and an `agent_message`.

Everything between those two steps is today's code: honey matching, guard, containment, the
provenance ledger, the callback and the skipped-checks log. A check added later reaches every
agent.

**Cursor's events.** Snare registers four:
- `beforeShellExecution` and `beforeMCPExecution`, because only these can ask;
- `preToolUse`, for every other tool (Read, Write, Grep, Delete, Task, and anything new). The
  adapter ignores Shell and `MCP:` calls there, which the dedicated events have already
  checked, so a honey hit is never sent twice;
- `postToolUse`, for exposure warnings and the provenance ledger.

**Strings in JSON strings.** Cursor sends `beforeMCPExecution`'s `tool_input` and
`postToolUse`'s `tool_output` as JSON-encoded strings. The adapter decodes them before
collecting strings. A value with escaped characters inside would otherwise be missed.

**Always a valid answer.** Cursor blocks the call when a permission hook answers with
malformed JSON. A Snare bug must not turn into an outage of every tool call. So:
- on Cursor, the hook always prints a well-formed `allow`;
- a panic in the core is caught and recorded as a skipped check, as M27 does today.

The honey check keeps its one exception: when the match itself succeeded, it blocks.

**No `failClosed`.** Setting Cursor's `failClosed: true` would block every tool call whenever
the `snare` binary is missing or broken. Snare's rule since M18 is to fail open, record the
skip and show it in `snare status`; it stays that way here.

## 4. Guard modes per agent

| Guard mode | Claude Code | Cursor | Codex |
|---|---|---|---|
| `ask` | asks | asks on shell and MCP calls; **denies** on other tools (Write, Read…), with a message that says so | **denies**, with a message that says ask isn't available in Codex |
| `deny` | denies | denies | denies |
| `warn` | logs | logs | logs |

The fallback is deny, not allow: a guard that silently lets the call through would
be worse than no guard, because the user would believe it works. `snare up` and
`snare status` print the effective mode per agent, e.g. `Codex: guard ask → deny (Codex
hooks can't ask)`. A user who wants Codex to run such calls can set guard to `warn`.

## 5. Install

`snare up` looks for `~/.cursor` and `~/.codex`, the same way it looks for `~/.claude` today.
For each one found:
- it adds Snare's entries to the user-level hook file, keeping every other entry byte for byte;
- it writes a backup first;
- `snare down` removes the entries;
- `snare up -agents claude,cursor,codex` limits it to the agents named.

Snare never writes project-level hook files.

**One command line, unchanged across runs.** The entry runs `"<snare>" hook -agent
<name> -config "<hook config>"`. Codex trusts a hook by its hash, so the entry must not change
between `snare up` runs. Snare never adds a version, a timestamp or a flag order that varies.
Two things still change it:
- **Moving the binary.** `snare status` names the path the entry runs. The docs tell users to
  keep `snare` in one place.
- **A new release that changes the entry.** The release notes say so, and that Codex will ask
  for trust again.

**Codex's trust step.** `snare up` prints:
`Codex: hook added; open /hooks in Codex once and trust it`.
Snare can tell whether the hook ran, but not whether Codex trusted it. So `snare status`
reports the last time each agent's hook ran (§6), and says so when it never has.

**Codex's `config.toml`.** If the user keeps their hooks inline under `[hooks]` there, Snare
still writes `hooks.json`. Codex merges both, and Snare doesn't rewrite a TOML file it didn't
create.

## 6. Status and liveness

- **Today:** `snare status` has one `Claude Code:` line. It becomes a line per agent found:
  - whether the hook is installed;
  - the effective guard mode;
  - the last time that agent's hook ran, from a per-agent timestamp that the hook writes;
  - skipped checks in the last 24 h.
- **The alert path check** (M11) also runs per agent: `snare up` feeds a synthetic event in
  each agent's format through `snare hook -agent <name>` and confirms the callback arrives.
  This proves that Snare's side works. Whether the agent calls the hook is shown by the
  "last ran" time once it has.

## 7. Exit criteria ($0)

1. **Fixtures from the docs.** For each event Snare registers, a payload is copied from the
   agent's official docs into `testdata/`, with its URL and the date it was read:
   - Cursor: `preToolUse`, `beforeShellExecution`, `beforeMCPExecution` and `postToolUse`;
   - Codex: `PreToolUse` and `PostToolUse`.

   Read tests parse each one. Write tests check every answer against the fields each doc
   lists. Neither test needs the agent installed.
2. **Same verdicts.** One scripted suite runs through all three adapters:
   - the M18 s1ngularity-shaped session: exposure warning on the read, egress blocked;
   - the M28 guard cases, in each mode;
   - the 20 benign sessions.

   The verdicts must match Claude Code's, mapped by §4:
   - every honey egress blocked;
   - every guard match given its mode's answer, or the documented fallback;
   - 0 of the benign calls matched.

   Each agent's own shapes are tested too: Cursor's string-encoded MCP input, a Shell call
   counted once, and Codex's `apply_patch`.
3. **Install round trip.** Run against a temporary home only, for each agent:
   - existing user hooks are kept;
   - Snare's entries appear once;
   - a second `snare up` changes nothing, byte for byte (the Codex trust hash);
   - `snare down` restores the original file.
4. **Never a malformed answer.** A fuzz test feeds the Cursor and Codex adapters random and
   truncated events, plus a forced panic in the core. Every run exits 0 or 2 with
   well-formed output, and every failure is recorded as a skipped check.
5. **Speed.** Per-check time for each adapter, reported against M18's honey check and M28's
   guard check. Parsing must not add more than 1 ms.
6. **Docs.**
   - INTEGRATIONS gets a section per agent, with its coverage table: what is checked, what
     isn't (Codex's hosted WebSearch, Cursor's cloud agents), and the Codex trust step.
   - The README's "how it works" names the three agents.
   - The threat model notes that a user can untrust or disable Snare's hook in either agent,
     as in Claude Code.

**Hand check, after the build (not an exit criterion; needs the user's own accounts).** One
real session in each agent, the same steps as the M28 guard check:
- a guarded value in a shell command;
- a honey `.env` read;
- a benign session.

For Codex, this also checks the `/hooks` trust step. Results go into §Results with
screenshots. Until it is done, the docs say "tested with the docs' payloads, not yet in a
real session".

## 8. Not doing, and why

| Agent | Why not now |
|---|---|
| GitHub Copilot CLI | A strong next candidate: it documents command hooks with `ask`, and accepts Claude Code's event format. Left out to keep M30 to two adapters measured well; the adapter design makes it a small follow-up. |
| Gemini CLI | Its docs say it was replaced by Antigravity CLI in June 2026. |
| Antigravity CLI | Documents `ask`, but every failure of a user hook is ignored, including a non-zero exit, so a crash fails open by design and exit 2 does nothing. Its config and payload shapes differ from all the others (`toolCall.name`, `toolCall.args`). Revisit once it is stable. |
| Devin (formerly Windsurf) | Devin CLI's docs say it also loads hooks from `~/.claude/settings.json`, in Claude Code's format, so Snare's existing hook may already run there. Its answer format differs (`decision: approve` or `block`), though exit 2 blocks. A hand check comes before any adapter. |
| Kiro, Goose | Command hooks exist, but the payload fields aren't fully documented, and Goose's hooks live inside plugins that a project config can disable. |
| Amp, opencode, Cline (SDK) | TypeScript plugin APIs, with no stdin contract: a shim would run inside the agent. opencode's `tool.execute.before` is reported to miss subagent calls (issue #5894, not confirmed in docs). |
| Cursor and Codex project-level hooks | Snare installs per user. A project file can be edited by whatever the agent is working on. |
| Rewriting tool calls (`updated_input`) | The same reason as M28: a rewritten call can do something the user didn't approve. |

## Results

All on branch `m30-agents`, 2026-12-17, on a Windows laptop (i7-11370H); CI runs the same
tests on Linux, macOS and Windows. No agent was installed and no model was run.

| Exit criterion | Evidence | Result |
|---|---|---|
| 1. Fixtures from the docs | 7 events in `internal/gateway/testdata/agents/`, sources in its README: Cursor's `preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `postToolUse`; Codex's `PreToolUse` (Bash and `apply_patch`), `PostToolUse`, with every field its generated schema requires. `TestAgentFixturesParse`. Answers are checked field by field: Cursor's against the three documented fields, Codex's against its schema's (`additionalProperties: false`) | Met |
| 2. Same verdicts | `TestAgentsGiveTheSameVerdicts`, per agent: the s1ngularity shape (one exposure warning on the read; egress blocked in a shell command, a write and an MCP call, one callback each); guard in each mode on a shell command, a write and an MCP call, with §4's mapping; 0 callbacks for guard. `TestAgentsBenignSessions`: 14 benign calls and 8 shell results carrying the user's secret, guard in `deny`: **0 matches, 0 callbacks, in each of the three agents**. Agent shapes: `TestCursorDecodesStringEncodedInput`, `TestCursorShellCountedOnce`, Codex's `apply_patch` in the suite | Met. One documented difference: a honey value in a web fetch isn't checked in Codex, whose hosted web search runs no hook |
| 3. Install round trip | `TestCursorInstallRoundTrip`, `TestCodexInstallRoundTrip`: the user's hooks kept, Snare's once, a second install byte-identical, undo returns the file byte for byte. `TestSoloAgentsEndToEnd`, with the real binary in a temporary home: `snare up` installs both and checks each installed command; a second `up` leaves both files byte-identical; `down` leaves the user's own Cursor hook file exactly as it was | Met |
| 4. Never a malformed answer | `TestAgentAnswersAlwaysWellFormed`: **2,103 runs** of random, truncated and honey-carrying events plus a forced panic, through all three adapters; every answer well-formed, the panic recorded as a skipped check and the call allowed. `FuzzAgentAnswers` ran about 1,400 inputs without a failure; Go's fuzzing engine on Windows started few new runs after that, while each run took well under a second | Met |
| 5. Speed | `BenchmarkAgentRead`, 3 runs each: Codex `PreToolUse` **1.2–1.9 µs**, Cursor shell **1.9 µs**, Cursor MCP (decoding the JSON string) **2.4–2.5 µs**, against a 1 ms budget. The whole no-match check (`BenchmarkHookNoMatch`): **4.9–5.6 µs**, against 4.7–5.3 µs on `main` on the same laptop | Met |
| 6. Docs | INTEGRATIONS "Cursor and Codex" with the coverage table and the trust step; README; the threat model's hook row names the gaps | Met |

**The suite can fail.** With the Codex fallback removed (Codex treated as able to ask), the
end-to-end test and `TestGuardFallbackSaysWhy` both fail.

**Not covered:**
- A real Cursor or Codex session: the hand check in §7. Until then the docs say the hook is
  tested with the docs' payloads.
- Cursor's name for a web fetch tool isn't documented. The generic `preToolUse` event checks
  any tool by its input, whatever its name, but that a web fetch goes through it is unconfirmed.
- What Codex's `/hooks` trust screen shows for Snare's entry.

## Changelog

- 2026-12-17: design registered.
- 2026-12-17, during the build, before the results:
  - **§6, the alert path check per agent.** The agents share one hook config and one callback
    path, which `snare up` checks once, as before. What differs per agent is the command line
    and the adapter. So instead of a callback per agent, `snare up` runs each agent's installed
    command on a harmless event and checks the answer. The run is marked as a self-check and
    doesn't count as the agent having run the hook.
  - **§6, "last ran".** It is recorded when a hook handles a tool result, in the state file
    that event already writes, not on every call. Touching a file on every call cost about
    35 µs on Windows, 8 times the check itself.
  - **Status.** The skipped-checks and guard lines are shared by the three agents. They are
    printed once, under the agent lines.
