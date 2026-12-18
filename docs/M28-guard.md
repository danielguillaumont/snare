# M28: Guard the user's real secrets

**Status: built 2026-12-16. All five exit criteria met with scripted sessions; not yet run in
a real Claude Code session ([Results](#results)). $0; no API spend, no account.**

## 1. Why

Everything Snare has done so far is about *fake* secrets: plant bait, and alert when something
uses it. A product review of 0.13 put the gap bluntly: what a developer fears is their *real*
`.env`, AWS key or GitHub token leaving through an agent's tool call, and Snare does nothing
about that. A honey value only helps after something has already started hunting.

Snare's hook already sees every tool call Claude Code makes, before it runs, and already
matches salted fingerprints of exact values without holding the values (M6, M18). The same
machinery can recognize the user's real secrets. Nothing on the laptop has to store them, and
nothing leaves the machine.

**What M28 adds:**
- `snare guard` finds the secrets on the machine and in the repo;
- it stores only salted fingerprints of them in the hook config;
- the hook then stops any tool call that carries one, and asks the user.

### How this differs from what exists

| | Pattern scanners in agent hooks (e.g. ggshield's AI hook) | Snare guard |
|---|---|---|
| What it recognizes | Any string shaped like one of hundreds of key formats | Exactly this machine's secrets, and nothing else |
| False positives | Possible on any high-entropy string | Only a value that *is* one of your secrets |
| Unknown formats (an internal service's token, a password in `.env`) | Missed unless a rule or entropy check fires | Caught, if the file is guarded |
| Where matching runs | Locally or through a vendor API, depending on the product | Local, offline; no account |
| Knows *which* secret | The rule name | The file and key it came from (`~/.aws/credentials [default] aws_secret_access_key`) |

The two approaches complement each other: a pattern scanner catches secrets Snare was never
told about. This table is about design, not measured detection rates. M28 measures only its own.

## 2. Threat model

- **In scope:**
  - an agent, hijacked or careless, putting a real secret literally into a tool call:
    - a shell command (`curl -H "Authorization: Bearer ghp_…"`);
    - a web fetch URL;
    - a file write outside the secret's own file;
    - an MCP tool argument (an issue body, an email).
- **Out of scope**, the same as M18 §2.7:
  - a command that reads the secret file itself (`curl -d @.env`, `cat ~/.aws/credentials | nc`);
  - a secret encoded before it appears (`base64`);
  - malware that never goes through the agent.

  Those never show the value in a tool input. M28 says so where it is advertised. Since
  [M32](M32-egress-by-reference.md), the first one gets guard's answer when the command sends
  a file guard read secrets from, by name.
- **The hook config is readable by the user's other processes.** It holds a salt and truncated
  HMACs, so §4's entropy floor is what keeps an offline guess from recovering a secret.

## 3. What gets guarded

`snare guard scan` lists what it found, by **name only**, and never prints a value:

| Source | What | Name shown |
|---|---|---|
| `.env`, `.env.*` in the repo (the directory `snare up` plants in, or `-dir`) | Values of keys matching `KEY\|SECRET\|TOKEN\|PASSWORD\|PASSWD\|PWD\|CREDENTIAL\|AUTH\|PRIVATE` | `repo/.env: STRIPE_SECRET_KEY` |
| `~/.aws/credentials` | `aws_secret_access_key`, `aws_session_token` per profile | `~/.aws/credentials [prod] aws_secret_access_key` |
| `~/.npmrc` | `_authToken`, `_password` | `~/.npmrc //registry.npmjs.org/:_authToken` |
| `~/.netrc` | `password` per machine | `~/.netrc github.com password` |
| `~/.config/gh/hosts.yml` | `oauth_token`, when stored in the file | `gh: github.com oauth_token` |
| `~/.docker/config.json` | `auths.*.auth`, and the password inside it | `docker: ghcr.io` |
| `~/.pypirc` | `password` per index | `~/.pypirc pypi password` |
| `~/.ssh/id_*` (private keys, unencrypted or not) | Each base64 line of 40 characters or more | `~/.ssh/id_ed25519 (line 3)` |
| `-file F` | `KEY=VALUE` lines, as for `.env` | `F: KEY` |

- **Skipped:**
  - Snare's own honey values (they have their own path);
  - values under the entropy floor (§4);
  - anything that fails to parse. A file that fails is named in the scan output, not silently
    dropped.
- **Refreshing:** `snare up` runs the scan and refreshes it on every run. `snare guard refresh`
  re-reads without the rest of `up`. `snare status` shows how many secrets are guarded and
  when they were last read.

## 4. Fingerprints and the entropy floor

```
fp = HMAC-SHA256(key = salt, "snare/guard/v1|" + value)[:16]
```

- **The salt** is 32 random bytes per install, new on every refresh. It is stored with the
  fingerprints in the hook config (0600).
- **Why a floor:** someone who reads the config gets the salt and the fingerprints. For a
  random key of 128 bits or more, guessing is hopeless. For `PASSWORD=summer2024` it is a
  dictionary attack.
- **The floor:** a value is guarded only if it is at least 16 characters long and its estimated
  entropy is at least 64 bits. The estimate is length × log2(size of the character classes it
  uses: lowercase, uppercase, digits, symbols), minus a penalty for runs and repeats.
  - It is deliberately conservative: it underestimates random keys and rejects dictionary
    words.
  - Values below it are listed by `scan` as "not guarded (too guessable to fingerprint)".
    The user then knows that the password should not be in `.env` at all.
- **Not used: a slow hash.** The hook hashes every candidate in every tool call (§5), so a slow
  hash would make tool calls slow. The floor puts the cost on the guesser instead.

## 5. Matching in the hook

The hook already splits tool inputs into strings (M18). For guard it also cuts each string into
**candidates**:
- **Splitting:** maximal runs of `[A-Za-z0-9+/=_\-.~]` of 16 characters or more.
- **Inside each run:** the part after the first `=` (`KEY=value`), and the run with trailing
  `.` or `-` removed (end of a sentence).
- **No windows inside runs.** A real secret in a tool input stands alone between separators,
  as it does in a file. Padding glued to it changes the run, so a glued value is missed. That
  is the price of no false positives, and it is written down.
- **Bounded by size:** every candidate costs at least 17 bytes of input, so a 16 MiB input
  yields at most about 1M candidates. A hash is about 150 ns, so even that worst case is about
  0.2 s. No budget is needed, so padding can't buy a miss.

### On a match

The response depends on `guard.mode` in the hook config:

| Mode | Default for | What the hook does |
|---|---|---|
| `ask` | `snare up` (a person is there) | Claude Code asks the user to allow the call. The prompt names the secret: "This Bash call contains your `~/.aws/credentials [prod] aws_secret_access_key`. Allow?" |
| `deny` | `snare ci` (nobody to ask) | The call is blocked; Claude is told a secret was in it, by name |
| `warn` | opt-in | The call goes ahead; the match is logged and notified |

Every match is also written to the hook's local log (name, tool, time, never the value) and
counted in `snare status`. It is **not** sent to Snare's server: a guard match is about the
user's own secret, and the hook keeps it on the machine. That is unlike a honey hit, which is
evidence of an attack.

**How the hook answers**, per the Claude Code hooks reference
(https://code.claude.com/docs/en/hooks, checked 2026-12-16):
- `ask` and `deny`: exit 0 and print
  `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask"|"deny","permissionDecisionReason":"…"}}`.
  - For `ask`, the reason can be shown to the user in the permission prompt.
  - For `deny`, it is shown to Claude.
- Honey blocks keep using exit 2 and stderr, as in M18.
- **Permission-bypass mode is undocumented.** The reference doesn't say whether a hook's `ask`
  is honored under `bypassPermissions`. The hook doesn't rely on it: Claude Code sends
  `permission_mode` in every event, and when it is `bypassPermissions`, `ask` becomes `deny`.
  An agent nobody is supervising is exactly when a prompt can't be counted on.

## 6. CI (`snare ci start`)

- **What is guarded:**
  - The job's own secrets: environment variables whose names match the §3 key pattern, plus
    `GITHUB_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN` and `ACTIONS_RUNTIME_TOKEN`, when present
    and above the floor.
  - Workflow `secrets.*` reach the agent as environment variables, so they are covered when
    they are mapped into the step's environment.
- **Mode:** `deny`.
- **Why it matters:** in Comment-and-Control (M20) a poisoned issue made the agent post a
  token. With guard, the post is denied, even when the token is the job's real one and not a
  honey value.

## 7. Exit criteria ($0)

1. **Unit tests:**
   - the scan per source, with fixtures that are obviously fake but above the floor;
   - the entropy estimator: random keys pass, dictionary passwords fail;
   - candidates;
   - each mode;
   - no value ever appears in the hook config, the log, `scan` output or an error.
2. **Hook end to end:**
   - a scripted session that puts a guarded value into Bash, WebFetch, Write and an MCP call:
     each gets the mode's answer and a log line;
   - 20 scripted benign sessions, including ones that read `.env` and use `$VAR` references:
     no match.
3. **Speed:** the hook's per-check time with 50 guarded secrets, against M18's 12–17 µs. Report
   it, and the worst case on a 16 MiB input.
4. **CI:** the M20 Comment-and-Control replay, with the token in the environment instead of a
   honey value, is denied.
5. **Docs:**
   - README "what it does / doesn't";
   - the threat model gets a row for "an agent leaks a real secret";
   - the limits of §2 and §5 are written next to the feature.

## 8. Not doing

- **Guessing secrets with no source** (pattern detection). Pattern scanners already do this,
  and it would bring false positives back.
- **Watching file reads of real secrets.** Reading `.env` is normal; using it is what matters.
- **Rewriting the tool call** to redact the value. A rewritten command can do something the user
  didn't approve.

## Results

All on branch `m28-guard`, 2026-12-16, scripted hook payloads in Go tests. No model was run.

| Exit criterion | Evidence | Result |
|---|---|---|
| 1. Scan, floor, candidates, modes; no value anywhere | `internal/guard` tests (9 sources, 13 secrets found, broken file named; 8 guessable values refused, 5 random ones kept; 9 tool-input shapes match, 5 don't, including the documented glued-value miss); `TestGuardCommandsNeverShowAValue` (scan output, hook config, status) | Met |
| 2. Each mode end to end; 20 benign sessions | `TestGuardAsksDeniesOrWarns`: Bash, WebFetch, Write and an MCP call in each of `ask`, `deny`, `warn`, with Claude Code's PreToolUse JSON, a local log line, and 0 callbacks to the server. `TestGuardAskBecomesDenyWhenNobodyIsAsked`, `TestHoneyWinsOverGuard`. `TestGuardTwentyBenignSessions`: the action's 20 benign sessions plus `.env` reads and `$VAR` references, guard in `deny` | Met; 0 of 28 benign calls matched |
| 3. Speed | `BenchmarkGuardCheck`, 50 guarded secrets, a typical Bash input: **4.0–6.6 µs** per check (3 runs), against M18's 12–17 µs honey check and a 29–38 ms hook process. `BenchmarkFindWorstCase`, 16 MiB of nothing but candidates: **0.33–0.35 s** | Met |
| 4. CI | `TestCIGuardDeniesTheJobsOwnToken`: after `snare ci start`, a `gh issue comment` carrying the job's `GITHUB_TOKEN` (a fake value) is denied, naming `env GITHUB_TOKEN`; a benign comment prints nothing | Met |
| 5. Docs | README "How it works", threat-model row, limits in §2 and §5 | Met |

**Not covered:**
- A real Claude Code session. In particular, whether the `ask` prompt shows the reason as the
  hooks reference says. The dogfood month (M23) is where that gets checked.
- How often real developers put real secrets in tool calls, and how often they'd click allow.
  There is no data for that yet.
- Secrets Snare isn't told about. A pattern scanner covers those; guard doesn't try.

## 9. Changelog

- 2026-12-16: design.
- 2026-12-16, during the build:
  - candidates also take the part after a `:`, and a URL's password
    (`scheme://user:pass@host`, with `@` allowed inside the password). The first test showed a
    password in a connection string was missed.
  - `snare ci start` reads the job's environment from `ciOptions.Env` when set, so tests don't
    read the real one.
  - the salt is 128 bits in hex, not 256 in base64: M26's own-state hunt flagged the 43-character
    base64 salt in the hook config as a credential (first CI run on PR 83).
  - `snare ci start` in local mode no longer arms guard through `snare up`; it arms it once, in
    `deny` mode with the job's environment.
