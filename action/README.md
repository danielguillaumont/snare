# Snare tripwires for agent jobs

Agents in CI read untrusted text (issues, comments, pull requests) and hold secrets in their
environment. This action arms a job with tripwires before the agent step:

- **Honey secrets.** It plants environment variables named like your real ones, plus a honey
  `.env` that is kept out of git. No honest job uses them.
- **A block before the leak.** It installs [Snare's hook](../docs/M18-agent-hooks.md) for
  Claude Code. A tool call that carries a honey value never runs: a `gh issue comment`, a
  `curl`, an MCP GitHub tool.
- **A failed job with the story.** When the job ends, any touch fails it. The job summary names
  the tripwire, the stage, the tool and whether the call was blocked. Honey values never
  appear in the summary.

```yaml
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: danielguillaumont/snare/action@v0.10.1
        with:
          honey-env: DEPLOY_API_KEY,RELEASE_SIGNING_TOKEN   # name them like your real secrets
      - uses: anthropics/claude-code-action@v1              # your agent step, unchanged
        with: { ... }
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `honey-env` | `DEPLOY_API_KEY` | Honey environment variables, exported (masked) to later steps |
| `hooks` | `claude-code` | `claude-code` installs the hook in `~/.claude/settings.json`; `none` skips it |
| `mcp-config` | | An MCP client config whose servers go behind Snare's gateway |
| `workspace` | the checkout | Where the honey `.env` goes; empty for none |
| `fail-on` | `alert` | `alert`, `warning` (alerts too) or `never` |
| `server-url`, `admin-key` | | A team Snare instead of one for this job. Tokens then call back to it, alerts reach its sinks, and a value used later, elsewhere, is still caught |
| `command` | `start` | `check` runs the check now, instead of when the job ends |
| `snare-version`, `snare-path` | | Which binary. A download is verified against the release's `SHA256SUMS` |

The `check` step sets three outputs: `alerts`, `warnings` and `incident`.

## Limits

- **Only agents with hooks are blocked.** Today that is Claude Code. Other agents still get the
  honey values and the end-of-job check: a leak is detected, but not stopped before it is
  posted.
- **The agent must read `~/.claude/settings.json`.** An agent action that sets its own `HOME`
  or replaces the user settings won't load the hook. Do one test run that calls `printenv`: a
  warning in the summary shows the hook is live.
- **Without `server-url`,** the Snare runs on the runner's loopback. It ends with the job, so a
  value stolen some other way and used later is not seen.
- **The download is checked against `SHA256SUMS` only.** That file comes from the same release
  over HTTPS. To verify the sigstore bundle, use `snare-path` with a binary you checked
  yourself.

Design and evidence: [docs/M20-ci-action.md](../docs/M20-ci-action.md).
