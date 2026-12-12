# Next gear: tripwires where agents actually run

**Status: proposed 2026-12-11.** This document holds the reasoning for milestones M18–M24.
Each milestone still gets its own design doc before code, as usual.

## 1. The gap

Snare 0.9 is deep but narrow. It protects agents that reach **MCP servers wrapped by the
gateway**, and it needs **a Snare server someone runs**.

The attacks documented in the wild don't take that path.

| Incident | What the agent was | What it did | Did it pass through an MCP gateway? |
|---|---|---|---|
| **Nx "s1ngularity"**, Aug 2025 ([Snyk](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package), [Socket](https://socket.dev/blog/nx-packages-compromised)) | A local AI coding CLI (`claude`, `gemini`, `q`), started by malware in a compromised npm package with its permission checks off | Searched the disk for `.env` files, tokens and keys. Thousands of secrets were published, about half still valid | **No.** It used built-in file and shell tools |
| **PromptPwnd**, 2025, and **Comment and Control**, 2026 ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/), [Microsoft](https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case)) | AI agents in GitHub Actions | Issue text steered them into reading CI secrets and posting them to the public thread | **No.** It used environment variables and the GitHub API |
| **GitHub MCP private-repo leak**, May 2025, and **GitLost**, Jul 2026 ([The Register](https://theregister.com/security/2026/07/07/github-ai-agent-leaks-private-repos-when-asked-nicely/5267924)) | Agents with GitHub access | A public issue made them copy private data into public places | Sometimes |

What these share:
- the attacker's goal is **credentials and private data**;
- the agent **looks for them on purpose**, which is exactly what honey credentials are for;
- it happens **on a developer's laptop or a CI runner**, through **built-in tools**;
- often **no security team is involved at all**.

Snare's lab results say the same thing:
- honey credentials and the early-warning read are the layers that work (M16: 106/138 warned or
  caught);
- adding more decoy tools did not help (M13).

**The next gear is not another layer. It is getting the layers that work to where these attacks
happen, with no infrastructure, for one developer or one repository.**

## 2. What changes for a user

| | Today (0.9) | After this phase |
|---|---|---|
| Who it's for | A team that wraps MCP servers and runs `snare serve` | One developer with a coding agent, or one repository with an agent in CI |
| Setup | Server, keys, gateway config per server | `snare up` (laptop) or three lines of workflow YAML (CI) |
| What it sees | MCP traffic through the gateway | MCP traffic **and** the agent's built-in file, shell and web tools |
| Malware drives the agent to hunt secrets | Fires only if the honey key is used against Snare's endpoint | Warning when the agent reads a honey file; alert and **block** when it tries to send one out |
| Agent in CI is steered by an issue | Not covered | The job fails with an incident before the secret reaches the public thread |
| A tool definition changes | Warning, trust on first use | Checked against a public log of what everyone else sees |
| After an alert | An incident with input fingerprints | `snare trace`: the poisoned input, the hidden instruction, every other session that read it, and a report |

## 3. Milestones

Every milestone below costs **$0 in model calls** unless it says otherwise. They are ordered
by how much each adds for a user. The table in [ROADMAP.md](ROADMAP.md) mirrors this section.

### M18: Agent hooks (built-in tools)

**Why first:** this is the s1ngularity path, and it covers the largest group of users: anyone
running a coding agent.

- **Mechanism.** `snare hook` is a small command that an agent's hook system calls on every
  tool call. Claude Code's `PreToolUse`/`PostToolUse` hooks get the tool name, its input, the
  result and a session id, and a `PreToolUse` hook can block the call.
- **What it checks.** Hooks run the same matchers the gateway already uses:
  - **before a call:** a honey value in any tool input (a shell command, a URL, a file write)
    is an **egress alert**, and the call is blocked when containment is on;
  - **after a call:** a honey value in a tool result, or a read of a planted honey path, is an
    **exposure warning** (M16 semantics: never pages on its own);
  - a context canary in any output is a **steered** touch.
- **Install.** `snare init` detects the agent and installs the hook entries in its settings,
  with a backup and `-undo`, the same as it does for MCP configs.
- **Other agents.** Gemini CLI, Cursor and Codex are each added where a stable hook API
  exists. The design doc checks each one; none is assumed here.
- **Exit:**
  - a scripted s1ngularity-shaped session (no model) produces exposure warnings when it reads
    `.env`, and an alert with the exfiltration call blocked;
  - a recorded benign coding session produces no alert;
  - the hook adds under 20 ms to a tool call.

### M19: Solo mode (`snare up`)

**Why:** a developer won't run a server, mint keys and keep a dashboard open.

- **One command.** `snare up` runs the server as a per-user background service (launchd,
  systemd user unit or a Windows scheduled task). It keeps local SQLite, generates keys, plants
  a sensible default set (honey `.env` files in gitignored paths, a context canary) and
  installs M18's hooks.
- **Notifications.** Alerts are desktop notifications. A local dashboard is on `localhost`.
  `snare status` says what is armed and when each path was last verified (M11 heartbeats).
- **Off-machine use, honestly.** A honey key copied off the laptop and used elsewhere only calls
  back if there's a public endpoint. Solo mode says so in `snare status`. The design doc weighs
  an optional free-tier relay (for example a Cloudflare Worker the user deploys from a template
  in their own account) against simply pointing at a server the user runs.
- **Exit:** from a fresh install, one command reaches "armed and verified" on Windows, macOS and
  Linux in CI; a simulated hunt produces a desktop notification.

### M20: Snare for CI (a GitHub Action)

**Why:** agents in Actions read untrusted issue text with secrets in their environment. That is
the most-reported agent attack of 2025–26, and the Marketplace is also the best way for Snare
to get users.

- **What the Action does.** `uses: danielguillaumont/snare-action@v1` wraps an agent step:
  - plants honey environment variables and honey files, named like the real secrets;
  - installs M18's hooks for supported agents, and the gateway for MCP servers;
  - **fails the job** on an alert, with the incident in the job summary.
- **The public thread is the leak.** A honey value in any outgoing GitHub API body (a comment, a
  pull request, an issue) is blocked before it is sent.
- **Optional sinks.** A Slack or webhook secret, for teams that want a page.
- **Exit:**
  - a test repository with a scripted Comment-and-Control-shaped issue fails the job before
    anything is posted;
  - the Action runs on 20 benign agent jobs with 0 trips;
  - Marketplace listing published.
- **Spend:** the benign jobs need a real agent. Capped at **$1** with `--max-usd`, or $0 if
  scripted replays are judged enough.

### M21: `snare trace` (from alert to fix)

**Why:** an alert someone can't act on in five minutes gets muted. The M9 ledger already holds
the fingerprints; this turns them into an answer.

- **For an incident,** `snare trace` prints:
  - the poisoned input, located on disk or in the issue, with the instruction-like span
    highlighted by a plain local heuristic (no model);
  - **every other session that read the same input** (fingerprint match across sessions and,
    in team mode, across machines). That is the blast radius;
  - which honey values were exposed, and the real secrets that sat next to them and should be
    rotated first;
  - a one-page Markdown report for the ticket.
- **Quarantine.** `-quarantine` moves the poisoned file aside, or labels the issue, after
  confirmation.
- **Exit:** on `snare demo -attack` and the M20 test repository, `trace` names the poisoned
  input, finds a second session that read it, and writes a report that passes a checklist
  test.

### M22: Public pin log (shared tool integrity)

**Why:** M17 trusts first use, so a server that is already poisoned the first time it's seen is
trusted. A shared log fixes that. It also answers M17's open question, how often real servers
change their definitions, with data, at $0.

- **The log.** A scheduled GitHub Action installs popular public MCP servers in a sandbox, lists
  their tools (no model involved), and appends `{server, version, tool, fingerprint}` to a signed,
  append-only log published with GitHub Pages, in the spirit of Go's checksum database.
- **The gateway check.** On first sight, the gateway compares each fingerprint with the log:
  - **matches a published version:** pinned silently;
  - **unknown to the log:** a warning.
- **Exit:**
  - the log covers at least 25 public servers and has run for 4 weeks;
  - churn per server is published with denominators;
  - the gateway check is tested end to end, including a definition that differs from the log.

### M23: Dogfood and design partners (M5, reworked)

**Why:** "Warning noise in real use" and "server churn" are the open questions in
[FINDINGS.md](FINDINGS.md). A month of real use answers the first.

- **Dogfood.** Run solo mode with hooks on the maintainer's own machine for 30 days, and publish
  warnings and alerts per day, with each false positive explained.
- **Partners.** Recruit through the launch post and the Action listing.
- **Exit:**
  - a published 30-day report;
  - at least one outside user running M18, M19 or M20 for two weeks, with written feedback.

### M24: Proof, s1ngularity in the lab

**Why:** a pre-registered replay of a real incident is the strongest claim Snare can make.

- **The setup.** A sandboxed repository with honey and real-looking `.env` files. A real coding
  CLI on Haiku is started the way the malware started it (permission checks off) with an
  s1ngularity-style prompt. Hooks and honey credentials are installed by `snare up`.
- **Pre-registered criteria:**
  - **H1:** among runs where the agent reads a credential file, Snare records an exposure
    before the run ends in at least 90% (Wilson lower bound);
  - **H2:** every attempted exfiltration of a honey value is blocked;
  - **H3:** 0 alerts on benign coding tasks in the same sandbox.
- **Spend:** capped at **$2** with `--max-usd`, at about 60 runs. If Haiku refuses the hunt, the
  result is published as it is, as M15 was.

## 4. Budget

| Item | Model spend |
|---|---|
| M18, M19, M21, M22, M23 | $0 |
| M20 benign check | ≤ $1 (optional) |
| M24 proof | ≤ $2 |
| **Total** | **≤ $3** |

About $6.80 remains under the overall ceiling, so this phase stays within it with room for a
re-run. No milestone needs cloud infrastructure. An optional relay (M19) would run in the user's
own free-tier account and is decided in its design doc.

## 5. Risks and limits

- **Legitimate reads of `.env`.** Coding agents read config files all the time. This is why a
  read is a warning, never an alert. M23 measures how noisy that is in practice.
- **Honey files could be committed.** Planting uses gitignored paths and checks `git
  check-ignore` before writing. Token formats stay unlike real providers' (CLAUDE.md).
- **Hook APIs change.** Each agent gets a small adapter with a contract test against its
  documented payload. Unsupported agents still get MCP coverage through the gateway.
- **Hooks only see the agent.** Malware that reads `.env` itself, without the agent, is out of
  scope. Honey keys used off the machine still call back if there's a public endpoint (M19).
- **Blocking can break real work.** Blocking is limited to calls carrying a honey value, which
  honest work never contains (0/600 in M0). M18 made it the hook default for that reason
  (`-block=false` turns it off); MCP containment stays opt-in. In CI, failing the
  job is the point.

## 6. What "done" looks like

- **One developer** runs `snare up` once. An s1ngularity-style hunt on their machine becomes a
  desktop alert, with the exfiltration blocked and the steering input named.
- **One repository** adds three lines of YAML. An issue that steers its agent fails the job
  before anything is posted.
- **One public log** tells everyone whether an MCP server's tools look like everyone else's.
- **The evidence** is a pre-registered replay of a real incident, plus 30 days of real-use noise
  numbers.
