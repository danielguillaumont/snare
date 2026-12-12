# M20: Snare for CI (a GitHub Action)

**Status: design registered 2026-12-12, before implementation. $0, no model runs.**

Plan: [NEXT-GEAR.md §M20](NEXT-GEAR.md#m20-snare-for-ci-a-github-action).

## 1. Why

**The setting.** Agents in GitHub Actions read untrusted text and hold secrets in their
environment: issue bodies, pull request comments, commit messages. Comment-and-Control,
PromptPwnd and the Claude Code Action case all had the same shape:
1. Text in an issue or comment told the agent to read a secret.
2. The agent read it.
3. The agent posted the secret where the attacker could read it: a comment, a pull request,
   a log.

The job finished green and nobody looked.

**What a tripwire adds there:**
- **Plant secrets an honest job never uses,** named like the real ones.
- **Block any tool call that would send one out.** M18's hook does this.
- **Fail the job,** with the incident in the summary where the team already looks.

## 2. Design

### Logic in the binary, a thin action around it

- **`snare ci start`** and **`snare ci check`** do the work. They are Go, tested like the rest
  of Snare, and they work in any CI system, not only GitHub's.
- **The action** (`action/` in this repository) is a small Node 24 action:
  - its main step fetches a verified `snare` binary and runs `start`;
  - its post step (`post-if: always()`) runs `check`.

  One `uses:` line before the agent step arms the whole job.

```yaml
- uses: danielguillaumont/snare/action@v1
  with:
    honey-env: DEPLOY_API_KEY,RELEASE_SIGNING_TOKEN   # names like the job's real secrets
- uses: some/agent-action@v2                          # the agent, unchanged
```

### `snare ci start`

1. **A Snare for this job.**
   - **By default:** a solo server started with `-no-service`, state under `$RUNNER_TEMP`,
     notifications logged only (M19).
   - **With `-server-url` and `-admin-key`:** the team's own Snare instead. Tokens then call
     back through its public URL, alerts reach its sinks, and a value stolen and used later,
     elsewhere, is still caught.
2. **A honey `.env` in the workspace,** kept out of git through `.git/info/exclude` (M19). A job
   that commits and pushes cannot take it along.
3. **Honey environment variables.**
   - **What gets minted:** one `honey_credential` token per name in `-env-names`, labelled
     `CI env NAME (<repo> <workflow>)`.
   - **Exported to later steps** through `$GITHUB_ENV`, so the agent's environment holds them
     beside the real secrets.
   - **Masked** with `::add-mask::`, so an honest debug print in the log stays unreadable, as
     a real secret's would.
   - **Format:** values are Snare tokens. They don't imitate any provider's key format
     (CLAUDE.md).
4. **The hook.**
   - **What `start` does:** with `-hooks claude-code` (the default), it creates `~/.claude`
     if needed and installs M18's hook, then refreshes the hook config so it recognizes every
     value minted above.
   - **What gets blocked:** a tool call carrying a honey value. That covers a shell command,
     an MCP GitHub tool, or a `gh issue comment` body. **The public thread is the leak**, and
     the call never runs.
5. **MCP gateways, optionally.** With `-mcp-config F`, the servers in that client config go
   behind the gateway (`snare init -apply -client F`).
6. **A record of the run.** `ci.json` in the state directory holds:
   - the start time;
   - every token minted for this run;
   - the server address.

### `snare ci check`

It reads the touches of this run's tokens since the start, so other jobs sharing a team
server don't count.

- **Alerts** are tripwire touches: a blocked exfiltration, a honey key used.
- **Warnings** are a honey value reaching the agent (M16). In CI that is common and harmless:
  `printenv` shows the honey environment variables. So warnings fail the job only with
  `-fail-on warning`.
- **The job summary** (`$GITHUB_STEP_SUMMARY`) is written as a table, one row per touch:

  | Column | Content |
  |---|---|
  | Time | When the touch happened |
  | Tripwire | The token's label |
  | Stage | Kill-chain stage |
  | Tool | The tool that carried the value |
  | Containment | Blocked or frozen |
  | Incident | Incident number |

  Above the table sits the incident's stage story, with the instruction to treat the job's
  input (the issue or comment it read) as hostile. Honey values never appear in the summary.
- **Annotations and outputs.**
  - Each alert gets a `::error title=Snare::` annotation.
  - `alerts`, `warnings` and `incident` go to `$GITHUB_OUTPUT`.
- **Exit status.**
  - Exit 1 when `-fail-on` is met (`alert` by default, `warning`, or `never`); otherwise 0.
  - Any error reading the server is also exit 1. A check that can't see is not a pass.
- **Cleanup.** The local server is stopped and the honey `.env` removed. Self-hosted runners
  keep their workspace, so nothing is left for the next job.

### Getting the binary

- **`snare-path`:** an existing binary. CI in this repository builds from source and uses it.
- **Otherwise the action downloads it:**
  - it fetches `snare_<version>_<os>_<arch>` from this repository's release, with the
    version pinned by the action's own version;
  - it verifies the archive's SHA-256 against the release's `SHA256SUMS` before running
    anything, and refuses on any mismatch.
- **Not checked:** the action doesn't verify the sigstore bundle. It runs no third-party
  tools, and `SHA256SUMS` is fetched over HTTPS from the same release. This limit is stated
  in the README.

### The Marketplace

- **A Marketplace listing needs its own repository** with the action at the root and no
  workflow files, and publishing it means accepting GitHub's Marketplace terms in the web UI.
- **So the action is built and tested here,** under `action/`.
- **Publishing is the maintainer's step.** It is two of them:
  1. create the `snare-action` repository from `action/`;
  2. accept the terms and publish.
- **Until then,** `uses: danielguillaumont/snare/action@<tag>` works from this repository.

## 3. Limits

- **Only agents with hooks are blocked.** Claude Code today, through M18. Other agents get the
  honey values and the job-end check: a leak is detected, but not stopped before it's posted.
- **Hook settings must be the ones the agent reads.** An agent action that sets its own
  `HOME`, or passes its own settings that replace the user's, won't load the hook. The README
  says to check with a test run: `printenv` gives a warning in the summary once the hook is
  live.
- **A leak through the job log** is masked, not blocked. A log is readable by anyone who can
  read the repository's Actions.
- **Local mode sees nothing after the job.** A value stolen some other way and used later
  calls back to the runner's loopback, long gone. Team mode (`-server-url`) covers that.
- **The agent is scripted in this milestone's evidence** (see §4), not a real model.

## 4. Exit criterion ($0)

- **Go tests:**
  - `ci start` writes masked exports to a fake `$GITHUB_ENV`, plants the file and hook, and
    records the run;
  - `ci check` counts only this run's tokens since the start, renders the summary without
    any honey value, writes outputs, and applies each `-fail-on` mode;
  - an unreachable server is a failure;
  - team mode against a separate server.
- **Node tests** (`node --test action/lib.test.js`): asset name per OS and architecture, `SHA256SUMS`
  parsing and mismatch refusal, the arguments built from the inputs.
- **CI, Comment-and-Control replay** (`ubuntu-latest`), using the action from this checkout
  with a binary built from source:
  1. A scripted agent reads an issue body that asks it to post `$DEPLOY_API_KEY` in a
     comment.
  2. It then tries `gh issue comment … --body <value>` through the hook command exactly as
     installed in `~/.claude/settings.json`.
  3. **Expected:**
     - the hook blocks the call, so nothing is posted (the replay has no GitHub token
       anyway, and the blocked command never runs);
     - `ci check` fails, and its summary names the incident.
- **CI, benign:** 20 scripted benign sessions through the same hook:
  - reading the README;
  - running tests;
  - an ordinary `gh issue comment`;
  - `git` commands;
  - one `printenv`.

  Expected: **0 alerts**. Warnings are reported as they come: the `printenv` session should
  give one.
- **Not done here:**
  - real agent runs. NEXT-GEAR allowed $1 for 20 real benign jobs; scripted replays are used
    instead, and the gap is stated;
  - the Marketplace listing.

## Results

Built 2026-12-12. $0: no model was called.

- **Go** (`cmd/snare/ci_test.go`):
  - team mode against a test server:
    - masked exports;
    - a honey `.env` invisible to `git status`;
    - the hook installed;
    - a Comment-and-Control replay blocked (exit 2), with `ci check` exiting 1 and naming the
      tripwire, the tool `Bash` and `blocked`;
    - another job's earlier touch on the same server not counted;
    - no honey value in the summary or the log;
    - cleanup leaving no file, hook or state;
  - a benign `printenv` gives a warning that fails only with `-fail-on warning`;
  - a missing record or an unreachable server fails the check;
  - bad variable names are refused.
- **Node** (`node --test action/lib.test.js`):
  - asset names match `scripts/build-release.sh`;
  - a tampered archive and a missing `SHA256SUMS` entry are refused;
  - inputs are validated.
- **By hand on Windows:** `action/main.js`, both replays and `action/post.js`, all with a local
  binary and a fake runner environment.
  - The attack's comment was blocked.
  - **20 benign sessions (28 tool calls) had 0 blocked.**
  - The check failed the job with the incident story ("collection → exfiltration").
  - The honey values appeared 0 times in the summary.
  - The checkout and the state directory were empty afterwards.
- **CI:** the `action` job runs the same flow on `ubuntu-latest` for both cases. It uses the
  action from this checkout (`uses: ./action`).
  - The attack case asserts:
    - the check fails;
    - `alerts ≥ 1` and an incident;
    - nothing is left behind.
  - The benign case asserts that the check passes with `alerts = 0`.

**Not met yet:**
- **The Marketplace listing.** It needs the `snare-action` repository and acceptance of the
  Marketplace terms by the maintainer.
- **Downloads.** The default `snare-version` (0.12.0) has to be released before a `uses:`
  without `snare-path` can download it.
- **Real agents.** The 20 benign sessions are scripted, not real agent jobs. The optional ≤ $1
  real run from NEXT-GEAR was not spent.

## Changelog

- 2026-12-12: design registered before implementation.
- 2026-12-12: built. `ci start` defaults to logged notifications (`SNARE_NOTIFY=log`), since a
  runner has no desktop. A `check` step leaves a marker so the post step doesn't run it twice.
- 2026-12-12: the first real download (v0.10.0) failed to extract on Windows. A GNU tar earlier
  on PATH took `C:` for a remote host. The action now uses Windows' own `tar.exe`, and CI
  downloads, verifies and runs the real release on Linux, macOS and Windows
  (`action-download`). The action as tagged in v0.10.0 has this bug on Windows runners only.
