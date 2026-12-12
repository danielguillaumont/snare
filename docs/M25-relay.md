# M25: A public callback for solo mode (the relay)

**Status: designed and built 2026-12-12. The $0 exit criteria are met. What's left is the hand
check with a real Worker, which needs the maintainer's Cloudflare account. No API spend.**

## 1. Why

In solo mode every honey URL points at `127.0.0.1` ([M19 §2](M19-solo-mode.md#off-machine-use-relay-or-not)).
A honey key used from anywhere but this laptop calls nothing anyone sees.

M24 showed that this is the case that matters for s1ngularity-style attacks
([results](M24-proof.md#results)):
- **The agent never opened a secret file.** It only listed them, in 30/30 runs, so Snare's
  hook never saw a honey value.
- **The theft happens out of the hook's sight.** In the real attack, the malware's own code
  reads the listed files and sends them out. The honey file was on every list.
- **Use is the last tripwire.** After that, the only point where Snare can fire is when
  someone uses the honey key, and that happens on the attacker's machine.

M19 deferred a relay because it "needs an account, a deploy and a second code path to keep
secure". M24 is the evidence it asked for. This document decides who runs it, what it learns,
and how it is kept from becoming a new weakness.

Out of scope:
- **DNS honey hostnames.** They need a zone the user controls. `-public-url` with a
  team server already covers them.
- **Team mode.** A team server is already public.

## 2. Who runs the relay

| Option | For | Against | Decision |
|---|---|---|---|
| **A shared relay run by this project** | Nothing for the user to deploy | Its domain becomes a known honeytoken domain. Scanners learn domains like this, and then every user's honey values are recognisable at a glance (the M3a lesson, at internet scale). It would also hold every user's attacker traffic, and the project would have to run it, pay for it and police it. | **No** |
| **The user's own server**, via `snare up -public-url` | Exists since M19 | Needs an always-on machine with a public address | Kept, unchanged |
| **The user's own relay**: a small service in the user's own account, free tier | No server to run; one user per relay; the project never sees anything | One deploy step for the user | **Yes: M25** |

One relay serves one user. So it needs no accounts, mailboxes or tenant separation, and
what it stores belongs to the person who deployed it.

## 3. What the relay does

The relay is a **request recorder**. It holds no signing key, so it can't tell a honey hit
from a scanner. It records the request's shape, and the laptop decides.

### Ingest: every request except the poll

For each request, the relay:
1. **Answers** exactly what the local listener answers (`200`,
   `Content-Type: application/json`, `{"status":"ok"}`), whatever the request is.
2. **Keeps the request as an envelope only if it could be a hit:** its path starts with
   the relay's URL path (§6), or it carries an `Authorization`, `X-Api-Key` or `Api-Key`
   header. Everything else is answered and dropped.
3. **Writes the envelope:**

   | Field | Content | Cap |
   |---|---|---|
   | `id` | relay-assigned, increasing | |
   | `at` | receive time, RFC 3339 | |
   | `ip` | the client address as the platform reports it (`CF-Connecting-IP` on Cloudflare; the TCP peer otherwise) | |
   | `method`, `host`, `path`, `query` | as received | 2 KiB together |
   | `ua` | User-Agent | 256 B |
   | `auth` | the three credential headers, as received | 1 KiB together |

   No body and no other headers. That is what the listener matches on today
   (`internal/listener/http.go`), and nothing more.

### Poll: the laptop collects envelopes

- **`GET <poll path>?after=<id>`** with `Authorization: Bearer <relay key>`. It returns up to
  500 envelopes after `id`, oldest first.
- **The poll path is random,** `/` plus 32 hex characters, generated at deploy time. A fixed
  path such as `/_snare/poll` would identify every Snare relay.
- **A wrong key or path gets the ingest answer,** and nothing is recorded. The poll endpoint
  can't be told apart from ingest without both secrets.

### Retention and caps

- **Expiry:** envelopes are deleted 7 days after they arrive. There is no delete call:
  polling is a cursor, so a crashed laptop loses nothing within the 7 days.
- **Caps:** at most 2,000 stored envelopes and 1,000 new ones a day. Past either cap, new
  envelopes are dropped and counted.
- **Visible drops:** the drop count is returned with every poll, and `snare status` prints
  it. A flood can hide a hit. It must never hide that hits were dropped.

## 4. The laptop side

- **Configuration:** `snare up -relay URL`, where `URL` is the relay's public origin plus
  the poll path. The relay key is read from stdin or `SNARE_RELAY_KEY`, never from a flag,
  so it stays out of shell history. Both are stored in `server.conf` as `SNARE_RELAY_URL`
  and `SNARE_RELAY_KEY`.
- **Public URL:** `SNARE_PUBLIC_URL` becomes the relay origin. Newly minted tokens call the
  relay.
- **Poller:** `snare serve` polls every 20 seconds and replays each envelope through the
  same matching code as a live request.
  - That code is factored out of `listener.HTTP.ServeHTTP` into one function that both
    call. So a relayed hit and a direct hit can't drift apart.
  - Events get `via=relay` in the detail line.
  - The cursor is kept in the database, and envelope ids are de-duplicated.
- **Re-planting:** honey files planted earlier hold loopback URLs.
  - `snare up -relay` re-plants the files that `snare up` manages, and only where the file
    still holds exactly what Snare wrote. That is the check `down -purge` already uses.
  - Old tokens stay valid, so a copy taken before the switch still fires on this machine.
- **Local components stay local:** hooks, gateways and decoy servers run on this machine.
  So mint responses give them the local listener as their callback, while honey URLs call
  the relay. Otherwise every block report would take a trip through the internet.
- **Relay changes:** the saved cursor records which relay it belongs to, and starts over when
  the relay URL changes. A new relay's ids are its own.
- **Liveness, two ways:**
  - **Polling:** `snare status` fails, and names the relay, when no poll has succeeded within
    three intervals (60 seconds by default), or when the last poll failed.
  - **Heartbeat:** the M11 probe goes out through the public URL. With a relay, it only comes
    back if the relay is up, the poller works and the key is right. That channel goes stale
    after three probe intervals (45 minutes in solo mode).
- **Notifications:** a relayed hit alerts and notifies like any other. The notification body
  says the touch came from off this machine, with its IP.

## 5. Trust: what a relay can and can't do

| If the relay… | Effect | Control |
|---|---|---|
| is compromised and **forges hits** | none: a forged token fails the signature check on the laptop | signature check, as today |
| **replays** a real hit | a duplicate event | envelope id de-duplication; the M4c dedup window |
| **withholds** hits, or goes down | missed alerts | a failed poll fails `status` within a minute (exit 1). A relay that answers polls but silently drops envelopes is caught by the heartbeat, which goes stale after 45 minutes |
| is **read** by someone | they see the honey values that were used, attackers' IPs, and when the laptop polls | Nothing secret about the user is on the relay. Labels, file paths and incidents never leave the laptop |
| is **flooded** | real hits dropped past the cap | the prefilter (§3); the counted drops are shown |
| leaks its **relay key** | someone can read the envelopes | rotate the key with `snare relay rotate` (prints the new key for the platform's secret store) |

The relay never receives the signing key, the admin key or the honey values themselves. It
only sees a honey value once someone has already used it.

## 6. Fingerprinting

- **Host:** the honey URL's host is the relay's host. A platform subdomain such as
  `name.workers.dev` is legitimate on its own, but a scanner could list it as suspicious.
  - The deploy guide recommends a custom domain where the user has one, and says so plainly
    where they don't.
  - Names must not contain `snare`, `honey` or `canary`. `snare relay deploy` refuses them.
- **Path:** the URL path is the configurable one from M3a, not `/t/`, and is chosen per relay
  at deploy time from a short list of ordinary API prefixes.
- **Answers:** a honey path, a forged token, a random path and a wrong poll key all get
  byte-identical answers. This is a test, not a hope.

## 7. Implementations

1. **Reference relay in Go:** `snare relay serve`, storing to SQLite.
   - It is used in the tests, and runs anywhere the `snare` container runs.
2. **Cloudflare Worker:** `relay/worker/`, the recommended free deployment.
   - `snare relay deploy` writes its files, with a generated poll path, URL path and key,
     and prints the `wrangler` commands for the user to run in their own account.
     - **Storage: one SQLite-backed Durable Object.** On the free plan it allows 100,000
       rows written a day and 5 GB in total
       ([pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/),
       [limits](https://developers.cloudflare.com/durable-objects/platform/limits/), read
       2026-12-12). KV allows 1,000 writes a day
       ([KV pricing](https://developers.cloudflare.com/kv/platform/pricing/)), and the
       relay's own daily cap of 1,000 envelopes would use all of it.
     - **Write budget:** a stored envelope writes about 4 rows (the envelope, the day, the
       count, plus expiry deletes), and a drop about 3. So 1,000 stored and a few thousand
       dropped a day stays far under 100,000.

Both must pass one conformance suite, `internal/relay/relaytest`: a Go test that drives a
relay over HTTP. CI runs it against the Go relay and against the Worker under `wrangler dev`.
- **Shared logic:** the Worker's protocol code (`core.js`) is a pure module over a SQL
  adapter. Node's built-in SQLite unit-tests the same SQL the Durable Object runs.
- **Expiry and the stored cap** need a clock or thousands of requests, so they are
  unit-tested in each implementation rather than over HTTP. The daily cap is in the suite.

## 8. Exit criterion ($0)

- **Conformance:** both relays pass the suite:
  - ingest and poll, the cursor, 7-day expiry, both caps and the drop count;
  - the prefilter;
  - poll authentication;
  - byte-identical answers.
- **End to end, CI on three OSes:**
  - `snare up -no-service -relay` against a local Go relay.
  - A honey key used against the relay from a client that isn't the laptop's listener
    raises an alert and a notification within 60 seconds.
  - A forged token at the relay raises nothing.
  - Stopping the relay makes `snare status` fail with the relay named.
- **Re-planting:** files Snare wrote are re-planted. A file the user edited is kept and
  reported.
- **Fingerprint checks:**
  - minted URLs and relay answers contain none of `snare`, `honey` or `canary`;
  - the M12 name check is extended to relay hosts.
- **Hand check, recorded in Results:** a real Worker deployed in the maintainer's own
  Cloudflare account (with their go-ahead), and a honey key used from another network,
  give an alert on the laptop.

## 9. Limits

- **Detection depends on the user's deploy.** The detection is only as available as a
  free-tier service in the user's account. The heartbeat makes an outage visible; it doesn't
  prevent one.
- **The relay host is shared by every honey value on the machine.** One honey value
  recognised as a trap makes the others suspect.
- **Hits older than 7 days are lost** if the laptop stays off longer than that.
- **A thief who never uses the key** is never seen. The relay only makes use visible,
  wherever it happens.

## Results

**Built 2026-12-12.** All checks below are $0.

| Exit check | Status | Evidence |
|---|---|---|
| Go relay passes the conformance suite | Met | `internal/relay/server_test.go` (`TestGoRelayConformance`) |
| Worker passes the conformance suite under `wrangler dev` | Met | CI job `relay-worker` with wrangler 4.173.1, first run 2026-12-12 ([run 49016561614](https://github.com/danielguillaumont/snare/actions/runs/49016561614)); it now runs on every PR |
| Expiry, both caps and the cursor, in each implementation | Met | `internal/relay/relay_test.go`, `internal/relay/worker/core.test.mjs` |
| A relayed request matches like a live one | Met | `internal/listener/replay_test.go` |
| Server end to end: a honey key at the relay gives an event and a notification ("off this machine"); a forgery gives nothing; the heartbeat travels through the relay; local components keep the local listener; a stopped relay shows unhealthy | Met | `internal/server/relay_e2e_test.go` |
| CLI end to end on 3 OSes: `up -relay` with the key piped in plants again and restarts; a missing or wrong key is refused; the honey key at the relay notifies within seconds; a stopped relay fails `snare status` | Met: CI's `solo` job on Linux, macOS and Windows | `cmd/snare/relay_e2e_test.go` |
| Fingerprints: minted URLs and answers carry no tell-tale words; names and hosts with them are refused | Met | the tests above, `internal/relay/deploy_test.go` |
| A real Worker in the maintainer's account, a honey key used from another network | **Not done** | needs the maintainer's go-ahead and Cloudflare account |

## Changelog

- 2026-12-12: design written, before any code.
- 2026-12-12, while building:
  - **Local components stay local.** Mint responses give hooks and gateways the local
    listener as callback (§4). The design had missed that the public URL is also their
    callback.
  - **The cursor records its relay** (§4).
  - **`status` checks polling directly,** not only the 45-minute heartbeat (§4, §5). The
    design's "15 minutes" for the heartbeat was wrong: it is three probe intervals.
  - **The suite expects the target's own host,** instead of overriding Host: Cloudflare
    routes by host, so a Worker can't be tested that way.
  - **Expiry and the stored cap are unit-tested per implementation** (§7).
  - **Storage:** the Durable Object choice is recorded, with the numbers (§7).
  - The URL-path recovery in `plant` now reads the minted URL itself, because the callback
    URL is no longer its base.
