# M31: Snare in GitHub Copilot

**Status: design registered 2026-12-17, before implementation. $0; no API spend, no account
needed for the exit criteria.**

## 1. Why

M30 put Snare's hook checks (honey egress, exposure warnings, guard) into Cursor and Codex
through an adapter per agent. Its §8 named GitHub Copilot CLI as the next candidate. Reading
Copilot's hook docs for this spec showed that the candidate is wider than the CLI:

- **One file, three surfaces.** Copilot CLI, the Copilot session target in VS Code and the
  GitHub Copilot app share one runtime and one hook format. A user-level file in
  `~/.copilot/hooks/` is read by all three. VS Code's hooks are in public preview.
- **Claude Code's shapes.** With PascalCase event names (`PreToolUse`), Copilot sends
  snake_case fields and reports Claude Code's tool names (`Bash`, `Read`, `Write`, `Edit`,
  `WebFetch`). Most of the existing reader applies.
- **It can ask.** `permissionDecision: "ask"` shows Copilot's own prompt, so guard's default
  mode works as it does in Claude Code.

M31 adds Copilot. It doesn't add checks. Two of Copilot's rules differ from the other three
agents and drive most of the design: a failing hook *blocks* the call (§3), and user hooks
can run inside Copilot's sandbox (§4).

## 2. What Copilot offers

Read from GitHub's hooks reference and Copilot CLI how-to, and VS Code's agent hooks page,
on 2026-12-17:
- https://docs.github.com/en/copilot/reference/hooks-reference
- https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-hooks
- https://code.visualstudio.com/docs/agent-customization/hooks

| | Claude Code (today) | GitHub Copilot |
|---|---|---|
| User-level config | `~/.claude/settings.json` | Any `*.json` in `~/.copilot/hooks/` (`$COPILOT_HOME/hooks/` when set): `{"version": 1, "hooks": {…}}`. Also an inline `hooks` field in `~/.copilot/settings.json` |
| Event before a tool | `PreToolUse` | `PreToolUse` (snake_case payload, Claude tool names) or `preToolUse` (camelCase, runtime names such as `bash`, `view`) |
| Event after a tool | `PostToolUse` (`tool_response`) | `PostToolUse` (`tool_result.text_result_for_llm`); `PostToolUseFailure` (`error`) |
| Tool name and input | `tool_name`, `tool_input` | `tool_name`, `tool_input` (parsed from a JSON string when possible). MCP and other tools without a Claude name keep their runtime names |
| Deny | exit 2, or `permissionDecision: "deny"` | `permissionDecision: "deny"` with a required `permissionDecisionReason` (shown to the agent); exit 2 also denies |
| Ask the user | `permissionDecision: "ask"` | `"ask"` shows Copilot's prompt. In autopilot mode and in the cloud agent, Copilot itself turns `ask` into a deny and tells the agent it couldn't ask |
| Crash or non-zero exit | Call proceeds | **The call is denied** ("Denied by preToolUse hook (hook errored)"), even if stdout said allow |
| Timeout | Call proceeds | Call proceeds (default `timeoutSec` 30) |
| Malformed answer | Ignored | Treated as no output: the normal permission flow |
| How the command runs | A shell string | A shell string per OS (`bash`, `powershell`, or `command` for both), or `exec` plus `args` with no shell (CLI only) |
| Several configs | All run | All run; a deny from any of them blocks |
| Sandbox | — | When the session sandbox is on, user hooks run **inside** it, under the agent's own file and network policy |
| Before a hook runs | Nothing | User hooks run without a trust step. Repository hooks need workspace admission |
| Parallel calls | — | `PreToolUse` hooks for different calls in a batch run concurrently |
| Off switch | `disableAllHooks` | `disableAllHooks` in a repository's `settings.json` skips every non-policy hook, user hooks included |
| Not covered | — | The cloud agent reads only the repository's `.github/hooks/`, so a user-level hook doesn't run there |

**Two details that matter for Snare:**
- Copilot also reads a repository's `.claude/settings.json`, but not `~/.claude/settings.json`.
  Snare installs Claude Code's hook at user level, so Copilot doesn't run it twice.
- `run_program` (programmatic tool calling) fires the hooks again for each tool call the
  program makes, so those calls are checked one by one.

## 3. Design: the fourth adapter

`snare hook -agent copilot`, with the M30 core unchanged.

**Read.** Snare registers the PascalCase events, so the payload is Claude Code's shape:
- `PreToolUse`: `tool_name` and `tool_input`, as today;
- `PostToolUse`: result strings come from `tool_result.text_result_for_llm`;
- `PostToolUseFailure`: result strings come from `error`. A failed command's error text can
  carry a value the agent has now read, so it counts for exposure;
- the session id gets the prefix `cp-`;
- the agent can always ask. Copilot handles the cases where nobody can answer.

**Write: always exit 0.** In Claude Code and Codex, Snare blocks a honey call with exit 2. In
Copilot, a non-zero exit denies the call and hides the reason. So every answer from the
Copilot adapter exits 0, and the verdict is in the JSON:
- **block:** `{"permissionDecision": "deny", "permissionDecisionReason": "The tool call failed. Try again later."}`,
  the same text the agent gets in every other agent (M8: the agent isn't told why);
- **guard:** `deny` or `ask` with guard's reason;
- **allow:** `{}`, which leaves Copilot's own permission flow in charge. Snare doesn't return
  `allow`, because in Copilot that would skip the user's own rules;
- **after a tool:** `{}`. Snare doesn't use `modifiedArgs` or `modifiedResult`, for the M28
  reason: a rewritten call can do something the user didn't approve.

**When the binary itself fails.** A panic in the core is already caught and becomes an allow
(M27). What remains is the process failing before Go runs: the `snare` binary moved or
deleted without `snare down`, or a fatal runtime error. In Copilot, that denies every tool
call. Snare's rule since M18 is to fail open, so the entry should not depend on the binary
being there:
- **On macOS and Linux:** the entry uses the `bash` field, `"<snare>" hook -agent copilot
  -config "<config>" || true`. Snare's own answers all exit 0, so `|| true` changes nothing
  when Snare runs, and turns a missing binary into empty output: no decision.
- **On Windows:** the same wrapper needs the `powershell` field, and starting PowerShell on
  every tool call may be too slow. The build measures it (exit criterion 5). If the median
  cost is under 100 ms, Windows uses the wrapper too. If it isn't, the Windows entry uses
  `exec` and `args`, which fail closed when the binary is missing. In that case `snare
  status` and the docs say so, and `snare down` remains the way to remove Snare.

The 100 ms bar is fixed here, before the measurement.

**Timeout.** `timeoutSec: 10`, as for Cursor. A slow Snare lets the call proceed, which is
Copilot's rule for timeouts.

## 4. The sandbox

When Copilot's session sandbox is on, user hooks run inside it, with the agent's own file
and network policy. Snare's hook needs:
- **to read** its hook config (fingerprints and the callback address) and guard's fingerprint
  file, under `~/.snare/`;
- **to write** its state file, the skipped-checks log and the read log;
- **to reach** the callback on `127.0.0.1`.

What the sandbox allows isn't documented for these paths. M31 doesn't guess:
- **What the build guarantees:** a hook that can't write its state or reach the callback
  still answers correctly. A honey value is still blocked and guard still applies, because
  both need only reads. Exposure warnings and alerts are lost in that case.
- **What it can't guarantee:** if the sandbox stops the hook reading its config, the hook has
  nothing to match and allows, silently. `snare status` would then show that Copilot's hook
  hasn't run since the sandbox was turned on, because "last ran" can't be written either.
- **The hand check** (§7) runs once with the sandbox off and once with it on, and records
  which of the three needs work. A fix, if one is needed, is a follow-up with its own spec.

Snare doesn't copy its config into `~/.copilot/hooks/`, where a sandboxed hook can always
read. That would put the callback key in a second place before we know it's needed.

## 5. Install and status

**Install.** `snare up` looks for `~/.copilot` (or `$COPILOT_HOME`) and writes one file,
`~/.copilot/hooks/snare.json`. Snare owns the whole file, so:
- nothing else in the user's Copilot config is read or rewritten;
- `snare down` deletes the file;
- a second `snare up` leaves it byte-identical;
- `snare up -agents` and `snare hook install -agent copilot` work as for the other agents.

Copilot has no trust step for user hooks, so `snare up` prints only that new Copilot sessions
pick the hook up.

**Status.** The M30 lines gain `Copilot: hook installed (…); last ran …; guard ask`, with a
note when the entry fails closed (§3, Windows). `snare up` runs the installed command once on
a harmless `PreToolUse` event and checks the answer, as M30 does for the others.

## 6. Guard modes

| Guard mode | Claude Code | Cursor | Codex | Copilot |
|---|---|---|---|---|
| `ask` | asks | asks on shell and MCP calls, denies on other tools | denies | asks; in autopilot and the cloud agent, Copilot turns it into a deny itself |
| `deny` | denies | denies | denies | denies |
| `warn` | logs | logs | logs | logs |

## 7. Exit criteria ($0)

1. **Fixtures from the docs.** `PreToolUse` (Bash, Write and an MCP tool), `PostToolUse` and
   `PostToolUseFailure` payloads, built from the reference's field lists, with the URL and the
   date read, in `internal/gateway/testdata/agents/`. Answers are checked against the
   documented fields: `permissionDecision`, `permissionDecisionReason`, and nothing else.
2. **Same verdicts.** Copilot joins M30's suite (`TestAgentsGiveTheSameVerdicts`,
   `TestAgentsBenignSessions`): honey egress blocked, exposure warned, guard per §6, 0 of the
   benign calls matched. A honey value in a `PostToolUseFailure` error counts as exposure.
3. **Exit 0, always.** Every path out of `snare hook -agent copilot` exits 0: allow, block,
   guard, a usage error, a missing or broken config, a forced panic, and M30's 2,103 random
   events. A block is a JSON deny, never an exit code.
4. **Degraded but correct.** With the state directory read-only and the callback unreachable,
   a honey call is still denied and guard still applies; nothing exits non-zero.
5. **The wrapper's cost.** The Windows PowerShell wrapper and the direct `exec` entry are each
   timed over 20 runs of a harmless event; the median decides §3's choice against the 100 ms
   bar. On macOS and Linux the `bash` wrapper is timed in CI the same way. A run with the
   binary missing confirms the wrapper's output is empty and its exit 0.
6. **Parallel calls.** 8 `PreToolUse` and `PostToolUse` processes at once on one session:
   every answer correct, the state file still valid JSON, no exposure lost.
7. **Install round trip.** In a temporary home: `snare up` writes `snare.json` and nothing else
   under `~/.copilot`; a second run is byte-identical; `snare down` deletes it; another file
   in `~/.copilot/hooks/` is untouched. The real-binary end-to-end test gains Copilot.
8. **Docs.** INTEGRATIONS gets Copilot in the agent table (and VS Code and the Copilot app);
   the README and site name four agents; the threat model notes the sandbox and the cloud
   agent.

**Hand check, after the build (not an exit criterion; needs the user's own Copilot
account).** One real Copilot CLI session, the same steps as the M30 hand check, run once with
the sandbox off and once with it on (§4). If possible, the same steps in VS Code with the
Copilot session target. Until then, the docs say "tested with the docs' payloads, not yet in
a real session".

## 8. Not doing, and why

| | Why not now |
|---|---|
| Copilot's cloud agent | It reads only the repository's `.github/hooks/`, and Snare doesn't write project files: a file the agent works on could disable it. A repository-level setup, with the honey and guard state the cloud sandbox would need, is a separate design. |
| `permissionRequest` | `PreToolUse` already sees every call. A second event would answer the same call twice. |
| Rewriting calls or results (`modifiedArgs`, `modifiedResult`) | As in M28: a rewritten call can do something the user didn't approve. |
| Policy hooks (`/etc/github-copilot/policy.d/`) | Machine-wide, installed by administrators with elevated rights. Snare installs per user. |
| HTTP hooks | Copilot can POST hook events to a URL, fail-open. It would save a process per call, but changes Snare's model of a local command that works offline. Worth measuring later. |

## Results

All on branch `m31-copilot`, 2026-12-17, on a Windows laptop (i7-11370H); CI runs the same
tests on Linux, macOS and Windows. Copilot was not installed and no model was run.

| Exit criterion | Evidence | Result |
|---|---|---|
| 1. Fixtures from the docs | 5 events in `internal/gateway/testdata/agents/`, sources and date in its README: `PreToolUse` for `Bash`, `Write` and an MCP tool, `PostToolUse`, `PostToolUseFailure`. `TestAgentFixturesParse`. Every answer is checked to hold only `permissionDecision` and `permissionDecisionReason`, a reason with every ask or deny, and never `"allow"` (`copilotWellFormed`) | Met |
| 2. Same verdicts | Copilot joins `TestAgentsGiveTheSameVerdicts`: one exposure warning on the read; egress blocked in a shell command, a write, an MCP call and a web fetch, one callback each; guard asks, denies or logs per §6 with 0 callbacks. `TestAgentsBenignSessions`: 14 benign calls and 8 shell results carrying the user's secret, guard in `deny`: **0 matches, 0 callbacks**. `TestCopilotFailureResultIsExposure`: a honey value in a `PostToolUseFailure` error gives one exposure warning, session `cp-…` | Met |
| 3. Exit 0, always | `TestCopilotAlwaysExitsZero`: every fixture and malformed seed, an oversized event, a honey write and a forced panic. `TestAgentAnswersAlwaysWellFormed`: **2,804 runs** of random, truncated and honey-carrying events, 700 through each of the four adapters; for Copilot every answer exited 0 with a well-formed JSON object. `TestCopilotHookCLI`, with the real binary: no `-config`, a missing config, a broken config and an unknown flag each answer `{}` with exit 0. `TestCopilotBlocksWithJSONNotExitCodes`: a honey call is `{"permissionDecision":"deny","permissionDecisionReason":"The tool call failed. Try again later."}` with exit 0 | Met |
| 4. Degraded but correct | `TestCopilotDegradedButCorrect`: the state file under a path that can't be a directory, the callback on a closed port: a honey call still denied, guard still asks, a benign call `{}`, a tool result `{}` | Met |
| 5. The wrapper's cost | `TestCopilotHookCLI`, 20 runs each after a warm-up, the median of each. Windows: snare directly **22.2 ms**, through `powershell.exe -NoProfile` **234.8 ms**: the wrapper adds **212.6 ms**, over the 100 ms bar. A first measurement with a separate script gave 19.8 ms and 233.2 ms. **So the Windows entry uses `exec` and fails closed**, as §3 set out; `snare status` and INTEGRATIONS say so. Only Windows PowerShell 5.1 was installed; PowerShell 7 was not measured. With the binary missing, the PowerShell wrapper gave empty output and exit 0. On CI's Windows runner: 17.1 ms and 190.4 ms, the wrapper adding 173.3 ms. On CI, the `bash` wrapper added **1.0 ms** on Linux (3.3 ms → 4.3 ms) and **3.6 ms** on macOS arm64 (9.5 ms → 13.1 ms), so macOS and Linux keep it | Met |
| 6. Parallel calls | `TestCopilotParallelCalls`: 4 honey `PreToolUse` and 4 honey-carrying `PostToolUse` events for four tools, in one session, at once: 4 denies, 4 `{}`, the state file valid JSON, **4 of 4 exposure warnings** | Met |
| 7. Install round trip | `TestCopilotHookFile`: the file is the same bytes on every run, has the three events with `timeoutSec: 10`, `bash` with `\|\| true` on macOS and Linux and `exec` on Windows, and reads back to the same binary and config; someone else's file, or one for another agent, is never taken for Snare's. `TestSoloAgentsEndToEnd`, real binary, temporary home: `snare up` writes `snare.json` and verifies the installed entry; a second `up` leaves it byte-identical; the entry, run the way Copilot runs it, denies a honey call, asks for a guarded value and answers `{}` to a benign call and to a failure; on macOS and Linux the wrapper with the binary moved answers nothing with exit 0; `status` shows Copilot's last run; `down` deletes `snare.json` and leaves the user's `audit.json` beside it untouched | Met |
| 8. Docs | INTEGRATIONS: Copilot in the agent table, the exit-0 and Windows notes, the sandbox; README; the threat model names Copilot's cloud agent and the sandbox. The site and social card describe the released v0.15.0 and change with the next release (changelog) | Met for the repository docs |

Reading a Copilot event costs **1.4–1.7 µs** (`BenchmarkAgentRead`, 3 runs), against Codex's
1.3–1.4 µs on the same run. The whole no-match check (`BenchmarkHookNoMatch`) was
5.1–5.2 µs, against 4.9–5.6 µs in M30.

**The suite can fail.** With a Copilot block answered by exit 2, as in Claude Code, five
gateway tests and the end-to-end test fail. With `PostToolUseFailure`'s `error` dropped,
`TestAgentFixturesParse` and `TestCopilotFailureResultIsExposure` fail.

The CI numbers are from the `solo` jobs of
[run 50173163669](https://github.com/danielguillaumont/snare/actions/runs/50173163669), which
print `TestCopilotHookCLI`'s medians.

**Not covered:**
- A real Copilot session, with the sandbox off and on: the hand check in §7. Until then the
  docs say the hook is tested with the docs' payloads.
- The tool arguments in the fixtures (`file_text` for a create, an MCP tool's name) are
  illustrative: the reference lists the event fields, not each tool's. Snare checks every
  string in `tool_input`, whatever the field is called.
- How Copilot starts a `powershell` entry (with or without a profile) isn't documented; the
  measurement used `-NoProfile`, the cheaper case. It didn't decide anything: even that case
  was over the bar.

## Changelog

- 2026-12-17: design registered. The Windows wrapper bar (100 ms median, §3) is fixed here,
  before the measurement.
- 2026-12-17, during the build, before the results:
  - **§5, `snare up`'s check.** On macOS and Linux it runs the installed entry through `bash`
    with the wrapper, as Copilot does, and expects `{}`.
  - **§7.8, the site and the social card.** They describe the released version, so they gain
    Copilot with the next release rather than now. The README says Copilot is on `main`.
