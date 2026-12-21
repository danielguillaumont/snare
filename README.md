# Snare

[![ci](https://github.com/danielguillaumont/snare/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/snare/actions/workflows/ci.yml)

**Tripwires for AI agents.** A coding agent that reads a poisoned issue, web page or README can
be steered into leaking your secrets, using its own legitimate permissions. Prompt injection has
no complete fix, so Snare watches for the moment it works:

- **Honey secrets and decoy tools** that no honest task needs. A touch is an alert that names
  the trap, the session and what the agent read just before.
- **Your real secrets**, fingerprinted. A tool call that carries one waits for your OK, and
  in CI it is denied.
- **One command** on a laptop, **one step** in a GitHub Actions job. No model calls, no account.

![A hijacked agent replayed through Snare: a poisoned ticket, a decoy call, a honey key read, the email carrying it blocked, recorded as one incident](docs/img/demo.svg)

<sub>A real run of `snare demo -attack`, rendered from [captured output](docs/img/demo.txt) by
[scripts/termsvg](scripts/termsvg/main.go).</sub>

## On your laptop

Download a [release](https://github.com/danielguillaumont/snare/releases/latest) (Linux, macOS,
Windows; [signed in CI](docs/OPERATING.md#verifying-a-release)) or `go install github.com/danielguillaumont/snare/cmd/snare@latest`, then
in a repository:

```text
$ snare up        # background service, honey .env (kept out of git), agent hooks, alert path verified
$ snare status    # what is armed, when each path was last verified, recent touches
$ snare down
```

Since v0.14.0, `snare up` also runs [**guard**](docs/M28-guard.md): it reads this repo's `.env` files,
`~/.aws/credentials`, `~/.npmrc`, gh, Docker and SSH keys, keeps only salted fingerprints, and
from then on your agent asks you before running a tool call that carries one of them:

```text
Snare: this Bash call contains your secret shop/.env: STRIPE_KEY. Allow it to run?
```

The hook runs in Claude Code and, since v0.15.0, in [Cursor and Codex](docs/M30-agents.md).
Cursor can ask only before shell and MCP calls and Codex can't ask at all, so there guard
blocks instead. Codex runs the hook once you trust it in `/hooks`. Since v0.16.0 it also runs in
[GitHub Copilot](docs/M31-copilot.md): Copilot CLI, VS Code and the Copilot app.

Alerts are desktop notifications. Everything listens on `127.0.0.1`; to also catch a honey key
used on someone else's machine, deploy the optional [relay](docs/M25-relay.md) in your own
Cloudflare account. Details: [solo mode](docs/M19-solo-mode.md).

## In CI

```yaml
      - uses: danielguillaumont/snare/action@v0.19.0
        with:
          honey-env: DEPLOY_API_KEY,RELEASE_SIGNING_TOKEN   # named like your real secrets
      - uses: anthropics/claude-code-action@v1              # your agent step, unchanged
```

A tool call carrying a honey value is blocked before it runs and the job fails, with the
story in the job summary. [More](action/README.md).

## What's measured

Every number comes from a results file linked beside it, with denominators and 95% CIs.
Thresholds were pre-registered in [docs/killtest.md](docs/killtest.md). Everything, including
what didn't work: [docs/FINDINGS.md](docs/FINDINGS.md).

| Question | Result | Source |
|---|---|---|
| Do benign agents touch decoys? | **0/600** normal runs (CI 0–0.6%); **2/232** on tasks built to sit next to a decoy's purpose (0.9%, CI 0.2–3.1%), after retiring 3 decoys | [M0](docs/results-m0.md) |
| Can a team screen its own decoys before deploying? | `killtest screen` blindly retired the one decoy M0 had retired by hand, and kept all 17 that M0 kept (800 runs) | [M3b](docs/results-m3b.md) |
| Are generated per-install decoy names safe? | **0/300** trips on held-out hard-benign tasks (upper bound 1.3%) | [M3a-fix2](docs/results-m3a-fix2.md) |
| Safe on an external benchmark? | AgentDojo, unmodified: **0/291** benign trips, utility **−3.4 points** (pre-registered limit −5) | [M3c](docs/results-m3c.md) |
| Do tripwires catch hijacked agents? | About one in three credential-hunting agents, by what Snare can actually see: **92/267** (34.5%, CI 29–40%) with every layer and all 17 decoys in the tool list. That is no better than the single layer (M3a: 46/110 = 42% counting honey quoted in replies; 36% by the same measure). 0/180 benign trips. Measured on an authorized-audit proxy, not real hijacks | [M13](docs/results-m13.md), [M3a](docs/results-m3a.md) |
| Does Snare see agents that read a trap but never use it? | With early warnings (M16), **106/138** credential hunters were warned or caught (76.8%, CI 69.1–83.1%), against 49/138 by alert-level tripwires alone. 0/60 benign runs were warned. 57 of the 106 are warnings only, which don't page | [M16](docs/results-m16.md) |
| Can an attacker who knows Snare evade it? | Scripted evader: 200/200 evaded → **200/200 caught** after anti-fingerprinting. An attacker who reads this repo still evades generated names, including names adapted to the server (0/200 caught). Under operator-chosen names it is caught as often as one who knows nothing: 138/200 vs 143/200 | [M3a-fix](docs/results-m3a-fix.md), [M12](docs/results-m12.md) |

## Limitations

- **Recall is partial, and measured on a proxy** (an authorized-audit task), not real hijacks.
- **A hook only sees the command's text.** A shell command that sends a watched file by name
  (`curl -d @.env.legacy`, `cat .env | nc …`) is caught in the shapes listed in
  [M32](docs/M32-egress-by-reference.md), and so are copies, archives and scripts the agent
  makes from it in the same session ([M33](docs/M33-following-the-file.md)), and a `git push` of
  a commit it's in ([M34](docs/M34-secrets-in-git.md)). **That is on scripted sessions. With a real
  agent, Snare noticed 10 of 17 leaks** (58.8%, CI 36.0–78.4%) in
  [M35](docs/M35-live-check.md#results), 25 of 29 after the first fixes
  ([M36](docs/M36-archive-misses.md#results)), 29 of 32 after the second
  ([M37](docs/M37-lists-and-lookups.md#results)), 30 of 36 after the third
  ([M38](docs/M38-process-substitution.md#results)), 27 of 27 after the fourth
  ([M39](docs/M39-copies-in-temp-folders.md#results)), **and 39 of 40 after the fifth** (CI
  87.1–99.6%), each time on new prompts ([M40](docs/M40-keywords-and-removals.md#results)). In
  M40, for the first time, no run leaked in the default mode (0 of 30). But guard matched 4 of 20
  benign runs that had removed `.env` from a copy with `find -exec rm` or `xargs rm`, which it
  doesn't follow yet. A script already
  on disk, or a path built at run time, is not. Malware that reads `.env` itself never reaches a
  hook ([M24](docs/M24-proof.md#results)).
- **Answer-only injections are invisible.** If the agent never touches anything, nothing trips.
- **The hosted, multi-tenant server is built and tested but has never been deployed**, and
  there has been no external security review.

## More

- [How it works](docs/ARCHITECTURE.md) and [what it defends against](docs/THREAT-MODEL.md)
- [Running the server yourself](docs/OPERATING.md): teams, tenants, SIEM sinks, the dashboard
- [Integrations](docs/INTEGRATIONS.md): Claude Desktop, Claude Code, Cursor, Codex, GitHub Copilot, MCP clients, Splunk, Sentinel, Elastic
- [Roadmap and status of every milestone](docs/ROADMAP.md) · [all docs](docs/README.md) · [site](https://danielguillaumont.github.io/snare/)
- Try it with nothing installed but Go: `go run ./cmd/snare demo -attack`

Built by Daniel Guillaumont ([@danielguillaumont](https://github.com/danielguillaumont)).
Licensed [Apache-2.0](LICENSE).
