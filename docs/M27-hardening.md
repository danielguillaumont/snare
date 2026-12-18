# M27: Hardening from an adversarial review

**Status: built 2026-12-16. Every finding below has a test that fails on 0.13's code and
passes now ([Results](#results)). $0; no API spend, no account.**

An adversarial read of the whole code base (Go and Python, every `internal/` package) found
ways to blind or bypass Snare that no test covered. This milestone fixes them, each with a
test that fails first, and corrects the docs that claimed more than the code does.

Each item below says what was found, how it fails, and the fix. A finding is fixed only when
a test reproduces the failure on the old code and passes on the new.

## 1. Detection that can be padded away

### 1.1 The listener's token scan (`internal/token`)

- **Found:** `Signer.find` checks at most 256 candidate windows per request, across every
  field together. The listener joins `Authorization`, `X-Api-Key` and `Api-Key` into one string.
  300 base32-class characters in `Authorization` use the whole budget, so a real token in
  `X-Api-Key` is never checked. The comment on `Find` says forged candidates "can't mask a
  real token", which is false past the budget.
- **Who it helps:** only an attacker who already knows the key is a tripwire, because nobody
  else pads. Severity: low. But a false comment in a detection path is a credibility bug.
- **Fix:**
  - Candidates are checked in order of cost to an attacker:
    1. runs exactly as long as a token (a value standing alone, as a real key does);
    2. windows inside longer runs, only then.
  - Each field (host, path, query, each credential header) is scanned on its own, with its
    own budget.
  - Padding one field can no longer hide a token in another. A token standing alone in a
    field costs one check, so hiding it needs more than 256 exact-length decoys in the same
    field. That stays possible for someone who already knows the value is a tripwire, and is
    written down in the threat model, not fixed: removing the budget would hand CPU to
    unauthenticated senders.
- **Test:** padding in one header with the token in another; 300 characters of padding glued
  to nothing; a token after 20 decoy runs.

### 1.2 The hook's egress match (`internal/token.Matcher`, `snare hook`)

- **Found:**
  - The matcher slides over at most 4096 windows. A shell command with 4200 letters before
    the honey value goes unblocked. Lowercasing makes every letter a base32 character.
  - `snare hook` reads at most 16 MiB. Beyond that the JSON is cut off, fails to parse, and
    the call is allowed.
- **Fix:**
  - The same order as 1.1: exact-length runs first, windows inside longer runs after.
  - **Oversized input:** a PreToolUse input over the limit is blocked, with a reason the
    agent sees. A 16 MiB tool call is not a normal coding step, and letting it through
    unchecked is the bypass. Every other hook failure still fails open (M18 §2.2), so a
    broken Snare never stops work.
  - **Unparseable input:** a PreToolUse payload that is too large to parse is treated as
    oversized. Anything else that won't parse is allowed, as before, and counted (§4).
- **What stays out of reach, now written down:** a value that never appears literally in the
  tool input. Examples: `curl -d @.env`, `base64 .env | curl ...`, or a script that reads
  the file itself. The hook matches what the tool call contains, not what the command will
  read. The PostToolUse exposure warning (M16) still fires when the agent *reads* the honey
  file. M18 §2.7, the threat model and the README now say this instead of "blocked".
- **Test:** padding before the value; an oversized PreToolUse; each named evasion, asserted
  as *not* blocked, so the documented limit stays true.

## 2. Ways to blind the relay (M25)

- **Found:**
  - The relay keeps any request with a credential header. Envelopes stay until the 7-day TTL,
    even after the laptop has polled them. 2000 junk requests fill the store, and every real
    hit is dropped for up to a week.
  - Drops reach the user only as a count in `snare status`.
  - The poller advances its cursor past an envelope whose replay failed (for example SQLite
    busy), so that hit is lost for good.
- **Fix:**
  - **Acknowledged polls delete:** a poll with `after=N` deletes envelopes with id ≤ N, which
    the laptop has stored. A flood now has to beat the poll interval, not the TTL.
  - **Per-source cap:** at most 100 stored envelopes per client address a day. Drops are
    counted per reason.
  - **Drops notify:** when the dropped count rises, the laptop sends a desktop notification,
    at most once an hour: "your relay dropped N requests at its caps".
  - **Cursor on failure:** the cursor stops before the first envelope whose replay failed. It
    is retried next poll and counted. After 3 failures the envelope is skipped, and that is
    logged and counted.
  - The Worker gets the same changes. The conformance suite gains the delete case, so CI keeps
    the two relays in step. The per-source case runs in each relay's unit tests, with the same
    inputs in Go and JavaScript: the conformance relay's daily cap of 5 is reached before any
    per-source cap could be.

## 3. Unbounded state

- **Alert dedup** (`internal/alert`): past 10k keys, every check scans the whole map under the
  lock, and nothing is evicted while entries are young. Spoofed DNS sources grow it. Fix: two
  generations of keys (the `limiterTable` design), and a per-source rate limit on the DNS
  listener. The source is the resolver, which serves many users, so the default is 20/s with
  a burst of 100, looser than HTTP's 5/s. Limited queries get the same answer.
- **Outbox** (hosted mode): the pending-delivery cap is global, so one tenant with a
  black-hole sink sheds everyone's alerts. Fix: a per-tenant cap. The global cap stays as a
  last resort.
- **MCP line reads** (`internal/gateway`): `ReadBytes('\n')` has no limit. Fix: a bounded
  reader, 32 MiB per message. Tool results carry file contents and images, so the bound is
  generous; it exists so a peer that never sends a newline can't grow memory forever. A
  longer line ends the session, with an error.
- **Sink test** (`/api/sinks/{id}/test`): it returns up to 512 bytes of the upstream body,
  which makes a readable SSRF oracle when private targets are allowed. Fix: return the
  status code only.

## 4. Fail-open, counted

The hook and the gateway fail open on purpose, but silently. Fix: each failed-open check
appends a line to the hook's read log, and `snare status` reports a count of fail-opens in
the last 24 hours with the last reason. A Snare that quietly stopped checking is now visible.

## 5. Schema versions and safe migrations

M26 converted hash columns in place, with no transaction, version or backup. If a user rolls
back to 0.13, every tenant key stops authenticating and nothing explains why. Fix:
- **Versioning:** `PRAGMA user_version` records the schema version.
- **Old databases:** a database without a version is version 0. Migrations run in one
  transaction, in order.
- **Backups:** before any step that rewrites data, the database is copied with
  `VACUUM INTO snare.db.bak-v<N>`, only when the database is a file.
- **Newer databases:** an older binary refuses to open one, with a message naming both
  versions and the backup. Releases from 0.14 on have the check. 0.13 can't be retrofitted,
  so the release notes say not to downgrade.
- **Malformed rows:** `unhex()` of malformed text becomes NULL, so the step fails the
  transaction instead of writing NULLs.

## 6. Docs that claimed more than the code

- README: "a shell command, web fetch or file write carrying a honey value is blocked" becomes
  "carrying a honey value literally", with a link to the documented evasions.
- THREAT-MODEL: the scan budget row, and the relay row's "drops always reported".
- M26: the status line (fixed in M26's results commit).

## Exit criteria ($0)

- A failing-first test for each item in §1–§5. The old code fails it, the new code passes.
- The relay conformance suite gains acknowledged deletes and the per-source cap, and passes
  for the Go relay and the Worker in CI.
- `go vet`, `go test -race`, fuzzing jobs and pytest pass. No existing test is weakened.
- The docs in §6 are corrected.

## Results

All on branch `m27-hardening`, 2026-12-16. "Fails before" means the test was run against
0.13's code and failed. Where a test needs an API that M27 added, it can't run on the old code,
and the table says "API added"; the finding itself was confirmed by reading the old code.

| § | Finding | Test | Fails before | Now |
|---|---|---|---|---|
| 1.1 | 300 base32 characters ahead of a token hide it from `Find` | `TestSignerPaddingCannotHideAToken` (5 shapes, base32 and hex) | Yes, all 5 | Found |
| 1.1 | Padding in `Authorization` hides a key in `X-Api-Key` | `TestHTTPPaddedHeaderCannotHideAKey`, `TestMatchFieldsBudgetsEachField` | Yes | One hit, right id |
| 1.1 | The scan budget still holds | `TestSignerScanStaysBounded` (5,000 decoys, 100k-character run, 2,000 v1 shapes) | n/a | ≤ 256 MACs |
| 1.2 | 4,200 letters before a honey value get a tool call through the hook | `TestMatcherPaddingCannotHideAToken`, `TestHookDocumentedEvasionsAreNotBlocked` | Yes | Blocked |
| 1.2 | A tool input over 16 MiB is cut, fails to parse, and is allowed | `TestHookOversizedToolInputIsBlocked` | API added | Blocked; results and detect-only installs pass and are recorded |
| 1.2 | `curl -d @.env`, `base64 .env \| curl`, a script reading the file | `TestHookDocumentedEvasionsAreNotBlocked` | n/a | Not blocked, as documented. Since [M32](M32-egress-by-reference.md) the first two, and a one-liner naming the file, are blocked when the file is watched (`TestRefFlipsTheDocumentedEvasions`) |
| 2 | 2,000 junk requests hold the relay's store for 7 days | Conformance step 6 (Go relay and Worker); `TestStoreAckDeletesAndPerSourceCap`; Worker unit test | Yes (conformance on the old Go relay: all 5 acknowledged envelopes still served) | Polled envelopes deleted |
| 2 | One sender can use the whole daily cap | Same, plus `sourceKey groups IPv6 by /64` | API added | 100 per sender (/64) per day |
| 2 | A hit whose replay fails is skipped by the cursor | `TestRelayPollerRetriesFailedReplays` | API added | Retried; skipped after 3 tries and counted in `snare status` |
| 2 | Drops only show in `snare status` | `TestRelayDropsNotify` | API added | Desktop notice, at most hourly |
| 3 | Dedup map grows past its mark and scans itself per call | `TestDedupBoundedUnderFlood` (50,000 new keys) | Yes (the same flood against the old map left 50,000 keys) | ≤ 20,000 keys, O(1) |
| 3 | DNS records without limit from one source | `TestDNSRateLimitPerSource` | API added | Burst, then same answer, not recorded |
| 3 | One tenant's dead sink sheds every tenant's alerts | `TestOutboxCapIsPerTenant` | API added | Per-tenant cap; others still queued |
| 3 | An MCP peer that never sends a newline grows memory | `TestEachLineIsBounded` | API added | Session ends at the bound |
| 3 | Sink test echoes 512 bytes of the upstream body | `TestSinkErrorsCarryStatusOnly` | API added (the old error text held the body) | Status code only; excerpt in the server log |
| 4 | Hook failures fail open silently | `TestHookSkippedChecksAreRecorded`, `TestStatusShowsSkippedHookChecks` | API added | Logged; `snare status` counts the last 24 h |
| 5 | Migrations: no version, no transaction, no backup; malformed text becomes NULL | `TestSchemaVersionIsRecorded`, `TestUpgradeBacksUpFirst`, `TestRefusesANewerSchema`, `TestMalformedRowsFailTheMigrationWhole` | API added | Version 1; `snare.db.bak-v0` before rewriting; newer databases refused; a malformed row rolls back everything |

**Cost of the scan change.** Checking standalone values first needed a second pass over the
input. Splitting runs by length in the one pass the scanner already made brought the speed
back. `go test ./internal/token -bench . -benchtime 3000x -count 3`, on the same Windows
laptop, medians:

| Benchmark | 0.13 (main) | M27 |
|---|---|---|
| 8 KiB, no candidate, 1 key | 41.9 µs | 44.2 µs |
| Adversarial long run, 1 key | 319 µs | 267 µs |
| Matcher worst case | 724 µs | 675 µs |

The differences are within run-to-run noise, which was up to 30% in the main column.

**Not covered:**
- A token behind 256 standalone decoys in the same field (§1.1).
- A flood from many addresses, which the per-sender cap doesn't stop. The acknowledged deletes
  and the drop notice are what limit and surface it.
- 0.13 opening a version-1 database. It can't be retrofitted, so the release notes say not
  to downgrade, and `snare.db.bak-v0` is the way back.

## Changelog

- 2026-12-16: design written from the review, before any code.
- 2026-12-16, during the build, before the results:
  - §1.1: the claim that the rate limit "bounds" hiding behind 256 decoys was wrong. It bounds
    CPU, not hiding. Rewritten as a documented residual.
  - §2: the per-source case moved from the conformance suite to each relay's unit tests. The
    conformance relay's daily cap of 5 is reached first.
  - §3: the MCP bound is 32 MiB, not 4 MiB. The "SDKs' order of size" reason was never checked,
    and tool results carry files and images. DNS limit defaults set: 20/s, burst 100.
