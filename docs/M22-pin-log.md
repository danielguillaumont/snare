# M22: Public pin log (shared tool integrity)

**Status: design registered 2026-12-12, before implementation. $0, no model runs.**

Plan: [NEXT-GEAR.md §M22](NEXT-GEAR.md#m22-public-pin-log-shared-tool-integrity).

## 1. Why

**The gap.** M17 pins a tool's definition the first time a gateway sees it, so a server that
is already poisoned at first sight is trusted. M17 also left one question open: how often do
real servers change their definitions? Without that number, nobody can tell whether an
integrity warning is noise.

**What M22 adds.** A shared, public record of what each popular server's tools look like, in
each published version:
- gateways can check first sight against it;
- the churn question gets data.

## 2. Design

### 2.1 The log

- **Its form.** It is append-only and signed, in the spirit of Go's checksum database.
- **Entries:** `entries.jsonl` holds one JSON object per line:
  `{"server", "package", "version", "tool", "fp", "first_seen"}`.
  - `server` is the `serverInfo.name` the server reports.
  - `package` is what was installed, such as `npm:@scope/name` or `pypi:name`.
  - `fp` is M17's `DefinitionFingerprint`: the SHA-256 of name, description and input schema
    in canonical JSON.
  - A tuple of server, version, tool and fingerprint is appended once, the first time it is
    seen.
- **Checkpoint:** `checkpoint` is a signed note covering the log.
  - It holds the origin, the entry count, the RFC 6962 Merkle root of the entries, and the
    time.
  - It is signed with Ed25519. The public key is compiled into Snare and is also published
    beside the log.
- **Append-only check.** A client keeps the last checkpoint it verified. A new log must keep
  that many entries with the same root, so history can't be rewritten without every client
  seeing it.
- **Runs:** `runs.jsonl` is unsigned and used for statistics only. Each collection run adds one
  line per server: the date, the package, the version, and `ok` or the error.
- **Where it's published:** GitHub Pages, at `https://danielguillaumont.github.io/snare/pinlog/`.
  Clients download the whole log, which is small, and verify it themselves; no server is
  trusted.

### 2.2 Collection

- **The servers:** `pinlog/servers.json` lists public MCP servers, npm and PyPI packages, with
  any arguments they need just to start. No credentials are given: servers that won't list
  their tools without one are recorded as failures, not given keys.
- **`snare pinlog collect`:**
  1. resolves each package's latest version from the registry;
  2. starts it with `npx -y pkg@version` or `uvx pkg==version`;
  3. runs the MCP `initialize` handshake, then `tools/list` across every page;
  4. writes one observation per tool.
- **Limits per server:** a 90-second timeout, at most 500 tools, and at most 4 MiB per
  response line. No model is involved.
- **`.github/workflows/pinlog.yml`,** two jobs:
  - **`collect`** runs third-party code, so it is fenced: one job per package, a read-only
    token without persisted credentials, no secrets, an ephemeral runner. Only its output file
    leaves it, as an artifact.
  - **`publish`** never runs a package. It reads each artifact as data: strict JSON, with
    length and character limits on every field. Each artifact may speak only for its own
    package, and only for a package on the curated list.
  - **A server name belongs to the first package that reported it.** A later package
    reporting the same `serverInfo.name` is refused at publish, and clients ignore such
    entries even if a log contained them. It appends new entries, signs the checkpoint
    with the `PINLOG_SIGNING_KEY` secret, updates `runs.jsonl` and `stats.md`, and pushes to
    the `pinlog` branch. `pages.yml` then publishes that branch under `/pinlog/`.
- **When it runs:**
  - daily, once the repository variable `PINLOG_ENABLED` is `true` (set together with the
    key), and by hand;
  - on pull requests that change the collector, which runs `collect` only.

### 2.3 Churn

`snare pinlog stats` writes `stats.md`, with these figures per server:
- days observed, and runs ok out of runs attempted;
- versions seen;
- version changes, and how many of them changed at least one definition;
- tools added, removed, and with a changed definition.

Totals come with denominators: definition-changing version bumps out of all version bumps, with
a Wilson 95% CI.

### 2.4 The gateway check

- **Turning it on:** a gateway config's `pin_log` names the log URL, the public key and a cache
  file. `snare plant gateway` sets it by default once a signing key is published, and
  `-pin-log=false` leaves it out.
- **Fetching:** the gateway never waits for the network at start.
  - It loads the cached log if there is one.
  - It fetches a fresh copy in the background when the cache is older than 24 h, and verifies
    it (signature, Merkle root, append-only against the cache) before replacing the cache.
  - A log that fails verification is ignored and logged.
- **First sight of a tool,** knowing the server's `serverInfo.name` from `initialize`:

  | Case | Result |
  |---|---|
  | Server unknown to the log | M17 as before: trust on first use |
  | Server in the log, fingerprint published for that server | Pinned silently, noted `listed` in the pin file |
  | Server in the log, fingerprint not published for it | A `pinlog_signal` warning, once per tool per session, noted `unlisted` |

- **Why the "unlisted" warning matters:** it means this definition differs from every version
  of that server the log has seen. That fits a tampered package, a local patch, a
  man-in-the-middle, or a release newer than the last collection.
- **Like M16 and M17,** it is a warning, never an alert on its own; a tripwire touch in the same
  session makes the incident Critical.
- **Changes after first sight** warn as in M17, listed or not. A malicious release is
  published, so the log would list it: the log proves a definition was published, not that it
  is benign.

### 2.5 A change from the plan

NEXT-GEAR said "unknown to the log: a warning". Here, a server the log doesn't know gets M17's
behaviour instead. Most gateways front private or niche servers the log will never cover, and a
warning on every one of them would teach people to mute the signal. The warning is kept for
what the log can actually speak to: a known server presenting an unpublished definition.

## 3. Limits

- **The collection sees what a fresh install lists, with no credentials.** Servers that list
  different tools when configured, or only once authenticated, are covered partly or not at
  all.
- **Fingerprints are of `serverInfo.name`'s tools.** A malicious server can claim a known
  name; it then gets warnings, not trust, unless it serves the published definitions
  verbatim, and then those are what the agent sees. A malicious package on the list can't get
  its definitions published under another package's name (§2.2), but it can misreport its
  own.
- **Freshness.** A release made after the last daily run is "unlisted" until the next run: a
  warning that clears itself.
- **One signer.** The log is as trustworthy as the maintainer's key and the workflow that holds
  it. The append-only check makes a rewrite visible, not impossible.
- **Fail-open.** With no log reachable and no cache, the gateway falls back to M17.

## 4. Exit criterion

- **$0, now:**
  - unit tests for the Merkle tree (against RFC 6962 vectors), the signed note, the
    append-only check and the index;
  - the collector against Snare's own `decoy-mcp` server;
  - snapshot validation (malformed, oversized, odd characters);
  - an end-to-end gateway test:
    - a listed definition is pinned silently;
    - an unlisted one warns, with a `pinlog_signal` touch, exactly once;
    - an unknown server behaves as in M17;
    - a tampered log, or one rewritten against the cache, is ignored.
- **Over 4 weeks after the key is set and the schedule is on:**
  - at least 25 public servers listed successfully;
  - churn published with denominators (§2.3).

  This part can't be met in this change. Results record the start date and the first run's
  coverage.

## Results

**Built 2026-12-12, $0.**

**Tests** (`go test ./internal/pinlog ./cmd/snare`):

- Merkle roots match RFC 6962 for the empty tree and sizes 1–8.
- Signed checkpoints verify. A wrong key, a tampered entry, a rewrite and a shrink are refused.
- The collector, against a scripted MCP server, pages through `tools/list` and fingerprints
  each tool. It records a server error, a bad tool name, and a hang (cut at the deadline).
- Publishing refuses:
  - a snapshot with bad fields, an unknown field, or control characters;
  - an entry for another package, or a package not on the list;
  - another signing key.

  A curated package claiming another's server name gets its run recorded as refused.
- `TestPinLogEndToEnd`, with a real Snare server, a planted gateway and a log served over
  HTTP:
  - published definitions are pinned silently, noted `listed`;
  - a tampered `send_email` under the same server name gives exactly one `pinlog_signal`
    warning, at stage `steered`;
  - an unknown server gets no verdict and no warning;
  - a log signed by another key is refused, and gives no warning.

**First collection,** run [48935026636](https://github.com/danielguillaumont/snare/actions/runs/48935026636)
on this PR, with no credentials:

- 27 of 38 curated servers listed their tools: 71%, Wilson 95% CI 55–83%. That gives 392
  tool definitions.
- Of the 11 that didn't, 10 exited at start, most for want of an API key: Brave, GitLab,
  Slack, Google Maps, Google Drive, EverArt, Sentry, Stripe, Supabase, HubSpot. That is the
  limit in §3. The eleventh, `mcp-server-sqlite`, also exited at start, which is not yet
  explained.
- The exit criterion's first half, at least 25 servers, is met by this one run.

**Publishing turned on 2026-12-12:**
- The signing key is set and the daily schedule is on.
- The first publish run, [48936140205](https://github.com/danielguillaumont/snare/actions/runs/48936140205),
  signed 392 entries. They are live at <https://danielguillaumont.github.io/snare/pinlog/>.
- `snare pinlog verify` checks the live copy against the public key
  `iEcMyaXMQHHg9LZACLzo3iCxFPbv+b5FMjYjt7KepfU=`, which is also embedded as
  `pinlog.PublicKey`. Planting now turns the check on by default.
- The 4 weeks start on that date.

**Not yet shown:**
- **Churn over 4 weeks:** due 2027-01-09.
- **A real-world gateway session against the published log.** The end-to-end test uses a
  local copy.

## Changelog

- 2026-12-12: design registered before implementation. §2.5 records one change from the plan.
- 2026-12-12, during the build:
  - **Collection:** one job per package instead of one job for all. Each snapshot may then
    speak only for its own package.
  - **Server names:** each belongs to the first package that reported it (§2.2, §3). Without
    this, a listed package could have had definitions published under a popular server's
    name.
  - **Collector tests:** they use a scripted MCP server built into the test binary, not
    `decoy-mcp` as §4 said. It covers paging and failures that `decoy-mcp` can't produce.
  - **Size limit:** the per-server limit is described as built (4 MiB per line), not
    64 KiB per tool.
