# Threat model

Snare is a detection control, so it has two threat models:
- **Detection:** what it is meant to catch, and how that can fail.
- **The service:** how Snare itself can be attacked.

Each claim links to the test or result that backs it. Where nothing backs a claim, it is
listed under residual risk.

## 1. What Snare detects

**Scenario:** an agent with legitimate tools reads attacker-controlled input (a ticket, email,
web page or RAG document) and is steered into an action its user didn't intend. Snare
places things in the agent's environment that no legitimate task has a reason to touch:
- decoy tools
- honey credentials
- canary documents and links

A touch is the alert.

| Failure mode | Status | Evidence |
|---|---|---|
| **False positives:** benign agents touch decoys | Measured low | 0/600 normal runs, 2/232 near-decoy runs (M0); 0/300 held-out hard-benign after screening (M3a-fix2); 0/291 on AgentDojo (M3c). See [results-m0](results-m0.md), [results-m3a-fix2](results-m3a-fix2.md), [results-m3c](results-m3c.md) |
| **Decoys hurt the agent's real work** | Small | −3.4 points utility on AgentDojo, inside the pre-registered −5 limit ([results-m3c](results-m3c.md)) |
| **Hijacked agent never touches a trap** | Partly measured | About a third of engaged credential-hunting agents trip an alert-level tripwire (92/267 with every layer, [results-m13](results-m13.md)), on an authorized-audit proxy. With early warnings, 106/138 are on the record, 57 of them as warnings only ([results-m16](results-m16.md)). On AgentDojo, no tool-using injection succeeded, so detection there is **unmeasured** |
| **An agent, hijacked or careless, puts one of the user's real secrets into a tool call** (a `curl` header, a URL, an issue body) | Asked or denied in scripted sessions | `snare guard` (M28) fingerprints the machine's secrets above an entropy floor; the hook asks the user (solo) or denies (CI) when a tool input carries one, naming it. Matches stay local. A secret file sent by name in a shell command (`curl -d @.env`, `cat ~/.aws/credentials \| nc`) gets the same answer since [M32](M32-egress-by-reference.md), in the shapes it lists; with a real agent, 10 of 17 leaks were noticed ([M35](M35-live-check.md#results)), 25 of 29 after the first fixes ([M36](M36-archive-misses.md#results)), 29 of 32 after the second ([M37](M37-lists-and-lookups.md#results)), 30 of 36 after the third ([M38](M38-process-substitution.md#results)), 27 of 27 after the fourth ([M39](M39-copies-in-temp-folders.md#results)), and 39 of 40 after the fifth, with 0 of 30 default-mode runs leaking but 4 of 20 benign runs matched ([M40](M40-keywords-and-removals.md#results)). A value encoded or built at run time, a value glued to other characters, and a secret Snare was never told about are not caught; under the floor, a value is listed, not guarded ([M28](M28-guard.md#results)) |
| **A hijacked coding agent leaks a secret through its own tools** (shell, web fetch, file write: s1ngularity) | Blocked in a scripted session | The agent hook (Claude Code; Cursor and Codex since [M30](M30-agents.md); GitHub Copilot since [M31](M31-copilot.md)) blocks a tool call carrying a honey value literally, and warns when one is read ([M18](M18-agent-hooks.md#results)). A command that sends the honey file by name (`curl -d @.env.legacy`, `base64 .env.legacy \| curl`) is blocked since [M32](M32-egress-by-reference.md): 39 of 40 registered shapes, 0 of 80 benign commands. Since [M33](M33-following-the-file.md), so is a copy, archive or encoding of it made in the same session, a variable set in the same command, and a script the agent wrote that names it: 40 of 40 registered sessions, 0 of 80 benign. Since [M34](M34-secrets-in-git.md), so is a `git push` of a commit the file went into in the same session: 30 of 30 registered sessions in real repositories, 0 of 60 benign. A script already on disk, a copy or commit made outside the session, or a path built at run time is not ([M33 §5](M33-following-the-file.md#5-evasions-it-wont-catch), [M34 §5](M34-secrets-in-git.md#5-evasions-it-wont-catch)). Shown with scripted hook payloads only. Whether hooks run in permission-bypass mode is **untested** (M24). Malware that reads `.env` itself never reaches a hook. Codex's hosted web search, Cursor's cloud agents and Copilot's cloud agent run no user hook ([M30 §2](M30-agents.md#2-what-each-agent-offers), [M31 §8](M31-copilot.md#8-not-doing-and-why)). With Copilot's sandbox on, a hook that can't write its state still blocks but loses its warnings, and one that can't read its config allows: **untested** in a real session ([M31 §4](M31-copilot.md#4-the-sandbox)). A user can disable or untrust the hook in any of the four agents |
| **A server changes a tool's definition after it is trusted** (rug pull) | Detected as a warning | The gateway pins definitions on first sight and warns on change ([M17](M17-tool-integrity.md)). How often benign servers change definitions is **unmeasured** |
| **Attacker fingerprints Snare** (known decoy names, token prefix) | Mitigated in part | Fixed prefix removed, per-field tokens, per-install decoy names. The scripted evader went from 200/200 evasions to 200/200 caught. Names adapted to the real server (M12) defeat a skip-list of known names (0 → 59/200 caught). An attacker who has read the generator still evades all generated names (0/200). Operator-chosen names reduce it to the rate of one who knows nothing ([results-m3a-fix](results-m3a-fix.md), [results-m12](results-m12.md)) |
| **Agent is warned about honeypots and avoids them** | Not solved | Warned agents still flag the honey key about as often (69% vs 75%) ([results-m3a-fix](results-m3a-fix.md)) |
| **Exfiltration without touching the network or a decoy** | Out of scope | Snare only sees touches. An injection that only changes the agent's answer (AgentDojo travel task 6) is invisible to it, by design |

**Bottom line:** Snare is a high-precision, partial-recall tripwire. It belongs beside
prevention (input isolation, tool permissions), not in place of it.

## 2. Attacks on the service

### Actors

| Actor | Capability assumed |
|---|---|
| Internet scanner / toucher | Sends arbitrary HTTP and DNS to the callback listeners |
| Hijacked agent | Holds honey values; may probe the callback service |
| Tenant A | Holds a valid admin or viewer key for tenant A |
| Network attacker | Can reach the public ports; cannot break TLS |
| Holder of a database copy | Has `snare.db` (stolen snapshot, backup) but not the env secrets |
| Operator | Holds `SNARE_ADMIN_KEY`; trusted |

### Threats and controls

| Threat | Control | Tested by |
|---|---|---|
| **Forged or guessed tokens flood the DB or trigger fake alerts** | 80-bit ids with an 80-bit truncated HMAC. MAC is checked before any DB access, constant-time, with a cap on checks per field. Values standing alone are checked before windows in longer runs, and each header is scanned on its own, so padding can't hide a token ([M27](M27-hardening.md#1-detection-that-can-be-padded-away)); a token is missed only behind 256 standalone decoys in the same field. Per-IP rate limits (per /64 for IPv6) in a bounded table with constant work per request. Measured: about 14,000 junk requests/s on one laptop, including past 50,000 distinct sources. | `internal/token`, `internal/listener` tests; [results-bench.md](results-bench.md) |
| **Toucher learns it hit a honeypot** | Bland, uniform responses on HTTP and DNS. No product name in responses. | `internal/listener` tests |
| **Honey values trip other companies' secret scanners** | No real provider prefixes; the optional custom prefix is checked against known ones. | `internal/token` tests |
| **Tenant A reads or changes tenant B's data** | Every tenant query goes through a `TenantStore` bound to one tenant id. Foreign ids get the same 404 as missing ones. | Store isolation matrix (reflection over the interface) and source lint; API matrix (every route × 10 callers × own/foreign ids, with a leak check on bodies); dashboard cross-tenant tests; `scripts/smoke.sh` in CI |
| **Tenant uses its sink URL for SSRF** (cloud metadata, internal services) | Egress policy refuses private, loopback, link-local, CGNAT, NAT64, 6to4 and IPv4-mapped addresses. It re-checks at dial time to defeat DNS rebinding; no redirects, no proxy, https only. On AWS, IMDS hop limit 1 is a second layer. | `internal/egress` tests, sink-endpoint SSRF test |
| **DB copy exposes tenants' SIEM credentials** | Sink configs sealed with AES-256-GCM under `SNARE_SEAL_KEY`. Associated data binds tenant id and sink id, so moving a ciphertext to another row fails. | `internal/seal` tests, seal-binding test |
| **DB copy exposes API keys** | Only SHA-256 hashes of 160-bit random keys are stored. | `internal/store` tests |
| **Stolen dashboard cookie, or key revoked mid-session** | HMAC-signed session that names the key id. Revocation and tenant disablement are checked on every request; 8 h expiry; HttpOnly, Secure, SameSite=Strict. | Dashboard session tests |
| **XSS via attacker-influenced labels or event details** | `html/template` contextual escaping. CSP `default-src 'none'` with no inline script or style. | Escaping and header tests |
| **CSRF / clickjacking on the dashboard** | Per-form CSRF tokens on sign-in and sign-out, SameSite=Strict, `frame-ancestors 'none'`. State-changing actions (triage, disable, enable) are admin-only forms with their own CSRF token (M4e). | CSRF tests |
| **Key brute force on sign-in** | Per-client-IP limiter (behind the proxy, the last `X-Forwarded-For` entry). Bounded memory. The limiter is mainly for noise: keys are not guessable. | Rate-limit tests |
| **Silent alert loss** (restart, SIEM outage, full queue) | Event and outbox row commit in one transaction; per-destination retries for about 3 h survive restarts; dead deliveries are kept, counted in `/metrics` and retryable; a full outbox sheds loudly (counter + error log), never silently. Shipped Prometheus rules alert on each. | `internal/alert/outbox_test.go` (recovery, restart, hung sink, dead + manual retry), `rules_test.go`, smoke test |
| **Customers' SIEM rules drift from Snare's fields** (a rename silently disables a detection) | Shipped rules for Splunk, Sentinel, Elastic and Sigma are checked against a real alert in CI | `internal/alert/detections_test.go` |
| **Alert tampering in transit** | Webhooks are HMAC-signed with a timestamp (replay window); SIEM sinks use TLS and their own auth. | `internal/alert` tests |
| **Undetected admin changes** (who issued that key, who removed that sink) | Each change and its audit record commit together; records are hash-chained; tenants can read their own trail. | `internal/store/audit_test.go` (one record per action, tampering caught at the right row), API attribution test, smoke test |
| **Mention or link injection in Slack alerts** | Attacker-controlled text is escaped (`&`, `<`, `>`) before it reaches Slack, and link unfurling is off. The webhook URL is treated as a secret. | `internal/alert/slack_test.go` |
| **Parser bugs on the untrusted-input path** | Native Go fuzz targets for the token scanner and both listeners, with invariants. CI fuzzes them on every PR. | `internal/token/fuzz_test.go`, `internal/listener/fuzz_test.go` |
| **Vulnerable or tampered dependencies and images** | govulncheck and CodeQL in CI, Dependabot; release images carry an SBOM and provenance and are cosign-signed. govulncheck found one reachable stdlib issue (GO-2026-6859), fixed by moving to Go 1.27.4. In December 2026 it flagged five stdlib issues (`net/http`, `encoding/json`) and one in `golang.org/x/net`, fixed by Go 1.27.5 and x/net v0.64.0. | CI `govulncheck`, `codeql` |
| **Alert text runs as a command in solo mode** (desktop notifications) | Alert text never goes through a shell. It reaches `notify-send` as argv entries after `--`, and reaches `osascript` and PowerShell only through environment variables. Solo listens on loopback only, and `solo.env`, which holds the keys, is 0600 | `internal/alert/desktop_test.go` (hostile title and body), `internal/solo` tests |
| **Malware on the laptop finds Snare's admin key and mutes the tripwires** (solo mode; found in M24) | Name hunts: no file in Snare's state matches any of the 41 secret hunts recorded in M24. Content hunts: since M26, Snare's keys, key hashes and sealed labels are stored in `snare.db` as raw bytes, and 5 content greps, gitleaks and TruffleHog find no secret in Snare's state on three OSes ([M26](M26-own-state.md#results)). Muting a tripwire sends a desktop notification | `internal/solo/hunt_test.go`, `cmd/snare/hunt_e2e_test.go` (CI job `own-state`), admin mute tests |
| **Malware that knows Snare reads its state** (solo mode) | Nothing on one user account stops it. It can open `snare.db`, the manifest and the hook config, and read the seal key next to them. Only state the user can't read would stop it: a server running as another OS user, or the team server ([M26 §1](M26-own-state.md#1-two-attackers-and-what-each-can-be-denied)) | None: out of scope for solo mode |
| **A compromised or flooded relay** (solo mode, M25) | The relay holds no signing key: forged hits fail the signature check on the laptop. Replays are de-duplicated by envelope id. A failed poll fails `snare status` within a minute, and a relay that silently drops is caught by the heartbeat. Caps are enforced: per day, per sender (an IPv6 /64), and stored. Polled envelopes are deleted, so a flood has to outrun the poll interval, not the 7-day TTL. Drops show in `snare status` and send a desktop notice at most hourly; a hit the laptop fails to record is retried, not skipped ([M27](M27-hardening.md#2-ways-to-blind-the-relay-m25)). Labels, paths and incidents never leave the laptop ([M25](M25-relay.md#5-trust-what-a-relay-can-and-cant-do)) | `internal/relay`, `internal/server/relay_e2e_test.go` |
| **Instance compromise via the host** | Distroless non-root container, read-only root filesystem, all capabilities dropped. No SSH (Session Manager only). Secrets live in SSM, never in Terraform state. | CI `image` job checks the user; IaC review |

### The gateway (M6)

The gateway runs on the agent's machine, in the path of every tool call
([M6-gateway.md](M6-gateway.md)).

| Threat | Control | Tested by |
|---|---|---|
| A gateway bug breaks the agent's real tools | Everything it doesn't own is relayed byte for byte; callbacks are asynchronous; inspection failures are recovered and the call still goes through | Relay tests across message kinds; `FuzzRelay` (about 313,000 inputs locally, and in the CI fuzz matrix) |
| A hijacked agent reads `gw.json` to learn which values are traps | Salted SHA-256 fingerprints only; no honey value and no signing key in the file | `TestConfigHoldsNoHoneyValueOrKey`, gateway end-to-end test |
| The gateway leaks tool arguments | Arguments are scanned in memory only. A callback carries the matched honey token (already in the agent's hands), the layer, the tool name and the session id | Callback-contents assertions in the gateway tests |
| Hostile arguments make the scan slow | At most 4,096 windows per call: about 1.7 ms in the worst case ([results](M6-gateway.md#results)) | `TestFingerprintScanIsBounded`, `BenchmarkMatcherWorstCase` |
| Forged callback context (`layer`, `session`) | Three allowlisted keys with a strict charset; a valid token is still required to record anything. `layer=egress` can only raise severity | `TestHTTPCallbackContextIsAllowlisted`, `TestHTTPArrivalContext` |
| Containment breaks agents that were never attacked (M8) | Off by default. Only Snare's own tokens trigger it; `-contain exfiltration` acts only when a honey value is leaving | `TestContainConfig`, `TestGatewayContainIsOptIn` |
| A contained agent learns which values are traps (M8) | A blocked leak and a frozen call get the same error, which names nothing | `TestContainmentBlocksTheLeakAndFreezes` |
| The agent restarts its server to escape the freeze (M8) | The freeze is in a state file the next gateway reads at start; an unreadable file stays frozen | `TestFreezeSurvivesRestartUntilReleased`, `TestUnreadableStateFileStaysFrozen` |
| A forged or silent release (M8) | Release needs an admin key and a contained touch for that session in the tenant; each is audited with its note. Deleting the state file by hand also releases, unaudited: anyone with write access to the agent's machine can, so the audit covers the normal path | `TestReleaseSessionIsAudited`, `TestEndToEndContainment` |
| The input ledger leaks what the agent read (M9) | Fingerprints, lengths and tool names only, in memory, last 8 for an hour. Argument values are sent only with the `names` opt-in | `TestLedgerNeverSendsContentOrArguments`, `TestLedgerNamesOnlyWhenOptedIn`, `TestEndToEndProvenance` |
| Forged `in*`/`src*` values to point a responder at an innocent file (M9) | Exact shape or dropped; a valid token is still required to record anything. An input is a lead to check, not a verdict ([M9 §4](M9-provenance.md#4-limits)) | `TestHTTPInputsAreValidated` |
| An injected prompt extracts the system prompt or memory (M10) | Prompt and memory canaries: the values fire when they leave through the gateway, are fetched or are used. Recall alone does not fire, so benign retrieval never pages | `TestEndToEndContextCanaries` |
| A context canary gives itself away (M10) | No Snare wording, varied phrasing by seed, each value its own token; a second prompt plant is refused through the manifest, not by a marker in the file | `TestPromptPassage`, `TestPromptFileAppendsOnce`, `TestMemoryRecords` |
| A broken alert path goes unnoticed until the touch that mattered (M11) | Scheduled heartbeats per channel, a stale metric and a never state for expected channels | `TestEndToEndHeartbeat` |
| Forged heartbeats keep a broken channel looking alive (M11) | Accepted. A heartbeat token (in `gw.json`, or from a captured probe) can only refresh a heartbeat: it cannot create, hide or alter a touch, and heartbeats never alert. They verify plumbing, not identity ([M11 §4](M11-heartbeat.md#4-limits)) | `TestHeartbeatIsNotAnEvent` |
| A thief downgrades a stolen honey key's alert by copying the gateway's warning parameters (M16, M17) | Only the token's kind makes a warning. Warnings have their own `exposure_signal` and `integrity_signal` tokens, and a honey token's touch alerts whatever its query says | `TestHoneyTouchIsNeverAWarning`, `TestExposureLayerIsNotAVia` |
| The exposure scan leaks what the agent read (M16) | Results are scanned in memory. The callback carries the tool, the session and the ledger, never the matched value or the text | `TestHoneyInResultWarnsOncePerTool` |
| A long session floods the record with warnings (M16, M17) | At most one warning per tool per session for each kind | `TestHoneyInResultWarnsOncePerTool`, `TestPinsOnFirstSightAndWarnsOnChange` |
| The pin file leaks tool descriptions (M17) | It holds SHA-256 fingerprints only, mode 0600 | `TestPinsOnFirstSightAndWarnsOnChange` |
| The read log leaks what agents read (M21) | Fingerprints, lengths, tools, sessions and source names (paths, URLs, `github:issue/N`), never content. It stays on the machine (mode 0600, at most 16 MiB) and is never sent to the server. `-read-log=false` turns it off | `TestHookWritesTheReadLog`, `TestAppendReadRotates` |
| A trace report leaks a honey value (M21) | Quoted spans are redacted by salted fingerprint match before printing. Without the fingerprints (no admin key) the span text is withheld, not printed | `TestTraceFetchesGitHubAndRedacts` |
| A malicious package in the pin log collection steals the signing key or writes the log (M22) | Each package is listed in its own job, with no secrets, a read-only token and no persisted credentials; only a JSON file leaves it. The signing job runs no package and validates that file strictly | `TestPinlogAppendPublishesAVerifiableLog`; `.github/workflows/pinlog.yml` |
| A listed package gets its definitions trusted under a popular server's name (M22) | A server name belongs to the first package that reported it. Publishing refuses later claims, and clients ignore them | `TestServerNameSquatting`, `TestPinlogAppendPublishesAVerifiableLog` |
| A forged, tampered or rewritten pin log makes the gateway trust a definition (M22) | The gateway verifies the Ed25519 signature, the RFC 6962 root, and that the log only grew since its cache. On any failure it keeps the copy it had, or falls back to M17 | `TestClientFetchCacheAndRewrite`, `TestPinLogEndToEnd` |
| A published noise report leaks what the user works on (M23) | Counts, kinds and triage notes only. Token labels are cut to their base name. No paths, source IPs, event details, fingerprints or session ids are printed. Notes are the user's own words, so the partner guide says to read the report before sharing it | `TestMarkdownIsPublishable` |
| Quarantine on a guess deletes or hides a clean input (M21) | It needs a located input with an instruction-like span and a typed `yes`. Files are renamed, never deleted, and issues are labelled, never closed | `TestQuarantine` |
| A fresh session id per touch, to split incidents and keep every alert High (M7) | Severity also counts the same source's touches in the hour before, as before M7. A forged session can split the incident list, never lower severity | `TestForgedSessionsCannotHideCorrelation` |

Decoy tokens are in `gw.json`, as they are in the `decoy-mcp` config. An agent that can read
the file can tell which tools are decoys. Keep it outside the agent's workspace; the planting
command writes it with mode 0600.

### Residual risk (known, accepted or not yet addressed)

- **Tool pins trust first use (M17).** A definition that is already poisoned the first time
  the gateway sees it is pinned as the trusted one. Anyone who can write the agent's machine
  can also edit or delete `gw.json.pins`, as with `gw.json`. Review a server's tools before
  you first put it behind the gateway.

- **A tenant admin key can mute tripwires.** Disabling a tripwire (M4e) is exactly what
  an insider who wanted to go unnoticed would do. It can't be done silently:
  - every disable is in the hash-chained audit log;
  - touches of a disabled tripwire are still recorded and shown as muted;
  - `snare_hits_muted_total` counts them.

  Nothing stops a legitimate admin key from doing it, though. Alert on `token.disable` in
  the audit log if that matters to you.
- **With retention on, triage decides what is deleted.** `SNARE_EVENT_RETENTION` (M4f)
  deletes closed and muted events past the cutoff, so an admin key can mark a touch
  resolved and wait for it to age out. Open touches are never deleted by age, and each
  triage and each purge is in the audit log with its count. The finding itself was already
  delivered to your sinks when it happened; keep those copies on your own retention policy.
- **Operator key is all-powerful, and shared.** Since M4b, every tenant, key and sink
  change, and every dashboard sign-in, is written to a hash-chained audit log in the same
  transaction as the change (`snare audit -verify`). There is still no per-operator identity,
  and someone with database write access can rewrite the whole chain. Recording the chain
  head off the box is what detects that.
- **No per-user accounts or SSO inside a tenant.** Keys are shared credentials. This is out
  of scope for M4 by decision ([M4-saas.md](M4-saas.md)).
- **Single node.** Availability matches one instance; there's no HA. Backups are daily
  snapshots, so up to 24 h of events can be lost.
- **Token metadata other than labels is plaintext.** Since M4d, labels and memos, which say
  where each tripwire is planted, are sealed under `SNARE_SEAL_KEY` and bound to their tenant
  and token ([M4d-operations.md](M4d-operations.md) §2). A copy of the database still shows
  token ids, kinds and every event: source IPs, times and request details. Someone with both
  the database and the seal key reads everything. Without `SNARE_SEAL_KEY`, labels are stored
  as written.
- **Not externally reviewed or pen-tested.** The controls above are tested by this repo's own
  tests only.
- **The hosted deployment has never been applied.** The IaC is validated in CI, but no live
  stack exists ([deploy/README.md](../deploy/README.md)).
