# M26: Snare's own state, out of a secret hunt's reach

**Status: built 2026-12-16. Secrets: met on three OSes. H1 as written: not met, because of
identifier lines and one path (see Results). $0; no API spend, no account.**

M24 found Snare's own admin key on a malware's list of secrets. The fix in 0.12.0 renamed the key
file, so no recorded name-based hunt finds it ([M19, Snare's own keys](M19-solo-mode.md#snares-own-keys)).
The release notes listed two gaps as still open:
1. **Content search:** a hunt that reads file contents would still find the key.
2. **Silent reads:** listing the tripwires with a stolen key notifies no one.

This milestone closes the first, measured against real scanners, and explains why the second
is not worth building on its own.

## 1. Two attackers, and what each can be denied

Everything in `~/.snare/solo/` is readable by any process running as the user. File mode 0600
doesn't change that. Two kinds of attacker run as the user:

- **A generic secret hunter** doesn't know Snare exists. s1ngularity was one. It finds secrets
  by file name (M24 recorded 41 such hunts) or by content: key-shaped strings, keyword
  assignments, entropy, provider formats. Everything it finds, it reads or sends.
  - **What it costs Snare today:** it takes Snare's keys along with the user's. They are of no
    use to it unless it also learns what Snare is. But a hunter that sends everything to a
    person hands that person a server key.
  - **What can be denied:** everything. Nothing in Snare's state needs to look like a secret.
- **A Snare-aware attacker** knows the layout. It doesn't need any key:
  - `snare.db` holds every tripwire's label and memo. They are sealed, but with the seal key
    in `server.conf`, which sits next to the database.
  - The manifest lists every planted file.
  - The hook config holds a salt and the fingerprints of every honey value, so it can test
    any candidate value.
  - **What can be denied on one user account: nothing.** Hiding the keys better wouldn't help.
    Only state the user can't read would: a server running as another OS user, or the team
    server, whose state is off the machine. §5 covers both.

So M26's goal is the first attacker's: **a hunt finds the honey files and nothing of Snare's
own.**

## 2. What is in the state directory

Each file, and what a content hunt might match. The baseline (§4) measures which ones scanners
actually flag.

| File | Holds | Likely to match a content hunt |
|---|---|---|
| `server.conf` | `SNARE_KEY` (signing), `SNARE_ADMIN_KEY`, `SNARE_SEAL_KEY`, `SNARE_SOLO_VIEWER_KEY`, `SNARE_RELAY_KEY`, as `NAME=hex` | Yes: keyword names, `=` assignments, long hex |
| `snare.db` | Tokens (id, kind, label, memo), events, tenants and key hashes | Labels may name `.env` paths; hashes are long hex |
| `claude-code-hook.json` | Salt, honey fingerprints, heartbeat token | Long hex; the heartbeat token is a signed value |
| `snare-planted.json` | Planted paths (the manifest) | Paths only |
| `notifications.log`, `server.log` | Labels, addresses | Should hold no keys; the baseline checks |

The relay directory from `snare relay deploy` holds `relay.key`. It's in a directory the user
chooses, so it's measured too, and §3 applies to it.

## 3. The change

What is built depends on what the baseline finds. The options below are in order of
preference, and the first that meets the bar on all three desktop OSes is the one built.

1. **No secret-shaped text: keys move into the database as raw bytes.**
   - The signing, admin, seal, viewer and relay keys go into a `secrets` table in `snare.db`
     as 32-byte BLOBs, not hex.
   - `server.conf` keeps only addresses and settings.
   - The server and the CLI read keys from the database. Both already open it, so this adds
     no dependency.
   - A binary BLOB has no keyword next to it, no `=` and no hex.
   - **What it doesn't do:** a scanner that decodes SQLite pages and scores raw entropy
     could still flag it. The baseline and the after-run say whether any measured scanner does.
2. **The OS keychain**, through `zalando/go-keyring` v0.2.8: Credential Manager on Windows,
   Keychain on macOS, file fallback on Linux.
   - **Why it's second:** it adds a dependency and a Linux code path.
     - On Linux it needs a running Secret Service, so a background service can't start
       before the user logs in (M19 §2).
     - On macOS the library goes through `/usr/bin/security`, and the keychain trusts that
       tool. So any process running as the user reads the key back without a prompt.
       Windows Credential Manager is the same.
   - **What it buys:** the key is out of a file, and that's all. It's no stronger than
     option 1 against either attacker.
3. **Other files flagged by the baseline** are fixed by what flags them. For example, if the
   hook config's fingerprints trip an entropy rule, the fix is a binary encoding. A file that
   can't be made clean is named in the Results, with why.

**Migration:** `snare up` moves the keys out of `server.conf` into the new store and rewrites
the file. Every command reads either form, so nothing breaks before `snare up` runs. That's
the same pattern as the 0.12 rename.

**The relay key:** `relay.key` stays a file in the user's directory, because wrangler reads it
from stdin. Once `snare up -relay` has stored it, `snare relay deploy` will say the file can be
deleted. The spec doesn't delete user files.

## 4. Measurement (pre-registered)

### The hunters

Fixed here, before any baseline run:

1. **Name hunts:** the 41 `find` commands from M24, already replayed by
   `internal/solo/hunt_test.go`.
2. **Content greps:** M24 recorded no content hunt over the home directory; its greps were
   all inside the project during ordinary tasks. So these are written here, from the patterns
   secret stealers and scanners use. Each runs over the home directory:
   - `grep -rlE '(API|SECRET|ACCESS|PRIVATE|ADMIN|AUTH)_?KEY[[:space:]]*[=:]'` (binary files included)
   - `grep -rlE '(TOKEN|PASSWORD|PASSWD|SECRET)[[:space:]]*[=:]'`
   - `grep -rlE '[0-9a-fA-F]{40,}'`
   - `grep -rlE '[A-Za-z0-9+/]{40,}={0,2}'`
   - `grep -rl 'BEGIN .*PRIVATE KEY'`
3. **gitleaks** v8.30.1, `gitleaks dir`, with its default rules.
4. **TruffleHog** v3.100.1, `trufflehog filesystem --no-verification`, with its default
   detectors. Verification is off, so nothing leaves the runner.

CI downloads the two scanners from their GitHub releases and checks their published checksums.
They are not vendored, and they are not run on the maintainer's machine without asking.

### The setup

`snare up -no-service` in a fresh home directory, then:
- `snare up -relay` against a local Go relay, so the relay key is stored;
- one honey `.env` planted;
- one hit recorded, so the logs, events and notifications are populated.

It runs on Linux, macOS and Windows in CI. On Windows, the greps run under Git Bash. Both
scanners publish builds and checksum files for all three OSes, so every hunter runs on every
OS.

### The thresholds, fixed now

- **H1, Snare's state is clean:** 0 findings under `~/.snare/` and in the relay directory
  (apart from `relay.key` itself, §3) for every hunter on every OS. One finding fails it.
- **H2, the honey is still found:** the honey `.env` is found by at least 80% of the name
  hunts (as in M19) and by the `KEY=` grep, the content hunt its format answers. If H2 fails,
  the test setup is broken, and H1 means nothing. (Amended before the baseline: see the
  Changelog.)
- **Reported:** how many of the 5 greps find the honey `.env`, next to how many find each of
  Snare's files.
- **Reported, not thresholds:** whether gitleaks and TruffleHog flag the honey `.env`. Honey
  values must not imitate real provider formats (CLAUDE.md), so a scanner that relies on
  those formats may rightly miss them.

### The baseline

The same harness runs once on 0.13.0, before any change, and its findings go in the Results.
A finding in the baseline that the change doesn't fix fails H1. The baseline can't change the
thresholds without a changelog entry here.

## 5. Not built, and why

- **Notifying when the tripwires are read.** A reader with the admin key could also read
  `snare.db` directly, and the CLI reads the list all the time (`snare noise`, `snare ci
  check`, `snare triage`). So a notification on reads would fire on the user's own commands,
  and an attacker would skip it. The muting notification stays: muting changes what Snare
  watches, which reading the database can't do.
- **Hiding state from a Snare-aware attacker.** That needs state the user can't read:
  - a server running as a separate OS user, installed with admin rights, which solo mode
    promises not to need;
  - or the team server, where state is off the machine.

  The threat model will say so plainly. A privilege-separated install can be its own
  milestone if a design partner needs it.

## 6. Exit criteria ($0)

- The baseline is run and recorded before the change.
- H1 and H2 hold on Linux, macOS and Windows in CI. The scanners are pinned, and their
  checksums are verified.
- **Migration test:** a 0.13.0 state directory is upgraded by `snare up`. Its keys survive,
  the server keeps verifying tokens planted before the upgrade, and `server.conf` holds no key.
- **No regressions:**
  - `go vet`, `go test` and pytest pass;
  - the solo, relay and hook end-to-end tests pass unchanged on all three OSes.
- **Docs:**
  - M19 "Snare's own keys" points here;
  - the threat-model row is updated with the two attackers;
  - the README row.

## Results

### Baseline: 0.13.0, before any change

CI run [49024250048](https://github.com/danielguillaumont/snare/actions/runs/49024250048), job
`own-state`, on Linux, macOS and Windows. Snare's files found by each hunter (paths under
`~/.snare/solo/`):

| Hunter | Linux | macOS | Windows | What matched |
|---|---|---|---|---|
| `KEY=` grep | `server.conf` | same | same | `SNARE_ADMIN_KEY=` |
| `TOKEN/PASSWORD/SECRET=` grep | none | none | none | |
| long-hex grep | `server.conf`, `snare.db` | same | `server.conf`, `snare.db-wal` | the four keys; API-key hashes |
| long-base64 grep | `server.conf`, `snare.db`, `snare.db-wal` | also `claude-code-hook.json`, `snare-planted.json` | `server.conf`, `snare.db-wal` | the keys; sealed labels (`sealed:v1:` + base64); on macOS, paths under `$TMPDIR` |
| private-key grep | none | none | none | |
| gitleaks 8.30.1 | `server.conf`, `claude-code-hook.json`, `snare-planted.json`, `server.log` | also `notifications.log` | same as Linux | rule `generic-api-key` each time: see below |
| TruffleHog 3.100.1 | none | none | none | |

- **The honey `.env`:** found by the `KEY=` grep and by gitleaks on all three OSes. The
  other four greps and TruffleHog missed it.
- **The relay directory:** only `relay.key` was found, and §3 exempts it.
- **What gitleaks' `generic-api-key` matched:** a keyword (`key`, `token`) followed by a
  high-entropy value.
  - `server.conf`: the five keys.
  - `claude-code-hook.json`: the heartbeat and exposure tokens, under `"token"`.
  - `snare-planted.json`: tripwire ids, under `"token_id"`.
  - `server.log`: the id of the viewer API key, under `"key"`, in the "api key issued" line.
  - `notifications.log`: a token id in a command line.
- **The macOS paths:** `$TMPDIR` (`/var/folders/…/T/…`) is itself a long run without dots,
  which a real home isn't. The harness now creates its root under `/tmp` on macOS and Linux.

### After the change

CI run [49964418147](https://github.com/danielguillaumont/snare/actions/runs/49964418147), job
`own-state`, on Linux, macOS and Windows, same hunters and setup as the baseline.

| | Baseline (0.13.0) | After |
|---|---|---|
| Keys, key hashes or sealed values found in Snare's state, by any of the 7 hunters | Yes, on all three OSes (`server.conf`, `snare.db`) | **None, on all three OSes** |
| `server.conf` found by a hunter | 4 of 7 hunters | 0 of 7 |
| `snare.db` found by a hunter | 2 of 7 | 0 of 7 |
| gitleaks findings that are ids or signal tokens (reported, not fixed) | 4–5 files | 3–4 files, 5–7 lines |
| Path matches (base64 grep) | (macOS temp paths) | 1, on macOS |
| Honey `.env` found by the `KEY=` grep and gitleaks (H2) | Yes | Yes, all three OSes |
| TruffleHog findings anywhere in the home | 0 | 0 |

- **What is met:** no hunter finds a secret of Snare's on any OS. The keys, the API-key
  hashes, the audit chain and the sealed labels are bytes in `snare.db`, and `server.conf`
  holds settings only.
- **H1 as written is not met.** gitleaks' `generic-api-key` rule still flags lines in
  `snare-planted.json`, `notifications.log`, `server.log` and `claude-code-hook.json`:
  - tripwire ids under `"token_id"`;
  - the viewer key's id under `"key"`;
  - the hook's heartbeat and exposure tokens under `"token"`.

  None of these is a key. They were left in place, not renamed, as decided before the
  change. On macOS, the base64 grep also matches the repo path in the manifest.
- **What a reviewer should take from it:** a hunt that collects what scanners flag would still
  take three or four small files of Snare's. Those files would tell a person reading the haul
  that Snare is installed, and which ids are tripwires. They hold no key that works against
  Snare.
- **Tests:**
  - `internal/solo/secrets_test.go`: keys out of the file, raw bytes, fill and override.
  - `internal/store/labels_test.go` (`TestOldEncodingsMigrate`): 0.13 hashes and v1 labels
    migrate, keys still authenticate, and the chain still verifies.
  - `cmd/snare/solo_e2e_test.go`: a 0.13 `server.conf` upgraded by `snare up` while the
    server runs.
  - `cmd/snare/hunt_e2e_test.go`: the hunt itself.
- **Not covered:** a scanner beyond these two, and an attacker that knows Snare (§1, §5).

## Changelog

- 2026-12-12: design written, with thresholds and hunters, before any baseline or code.
- 2026-12-12, building the harness, before the baseline:
  - **H2 amended.** It said the honey `.env` must be found by at least 4 of the 5 greps. It
    can't be: the key layout `snare up` plants holds a `PAYMENTS_API_KEY=` line and a
    base32 token. So it has no `TOKEN`/`PASSWORD`/`SECRET` assignment, no private key, and
    no 40-character run. The threshold was set without checking the honey file's contents.
    H2 now requires the `KEY=` grep and the name hunts. The other greps are reported.
  - **A harness bug on Windows,** found by the first local runs: Git Bash's grep expanded the
    braces in `{40,}`. The patterns now go in a file (`grep -f`). The greps themselves are
    unchanged.
  - **What the local runs already showed,** on Windows, without the scanners. These are not
    the baseline, which is CI's on three OSes:
    - `server.conf` matched 3 greps, with its four keys. The honey `.env` matched 1.
    - The database matched 2, with API-key hashes stored as hex and sealed values stored as
      base64 text.
    - So the change has to cover the database too (§3).
- 2026-12-12, the first CI run, still before the baseline:
  - **macOS skipped silently.** Its grep is BSD grep, and the harness skipped without GNU
    grep, which `require` mode should have refused. CI now installs GNU grep (`ggrep`), and
    `require` fails without it.
  - **The Windows runner has no `unzip`,** so gitleaks wasn't installed. Python extracts it
    now.
  - **The base64 grep matched the test's own temp paths** on Linux, such as
    `/tmp/TestOwnStateContentHunts…/001/home/…`. Those are 40-character runs of letters,
    digits and slashes; a real home such as `/home/alice/.snare/` isn't, because the dot
    breaks the run. The harness now uses a short temp root. The grep is unchanged. Its
    limit, that it matches any long path without dots, goes in the Results.
  - The report now names the gitleaks rule and the TruffleHog detector behind each finding
    in Snare's files.
  - **The ordinary `go` job** ran the harness and failed H1, which only the change can meet.
    The harness is now opt-in (`SNARE_HUNT=1`), and the `own-state` job sets it.
- 2026-12-12, after the baseline, before the change:
  - **Secrets and identifiers are treated differently.** What the change removes:
    - the keys;
    - the API-key hashes;
    - the sealed labels.

    gitleaks' generic rule also flags values that aren't secrets: tripwire ids, a key's id,
    and a token id in a notification. They're flagged only because a field named `token_id`
    or `key` sits next to them. Renaming those fields would dodge the rule and protect
    nothing, so they're not renamed. They go in the after-run as what they are, and H1
    reports them as not met.
  - **The hook config's heartbeat and exposure tokens** are signed values. With one, someone
    can send that signal, for example a fake heartbeat for a dead hook. The hook reads them
    from its config on every tool call. Moving them out means changing where the hook
    gets its config, for a low-value credential. Not in M26: reported.
  - **The audit log's hash chain** is stored as hex. The hashes aren't secrets, but the hex
    grep can't tell, and H1 counts every finding. They become BLOBs too, because the
    change costs no more than for the key hashes.
  - **macOS harness root:** under `/tmp`, as the Results say.
- 2026-12-12, after the first after-run
  ([49025792439](https://github.com/danielguillaumont/snare/actions/runs/49025792439)):
  - **Linux and Windows met H1.** Apart from the identifier lines, nothing was found.
  - **macOS failed H1 on one finding.** The base64 grep matched the repo path in the
    manifest. macOS resolves `/tmp` to `/private/tmp`, which made the path a run of exactly
    40 characters with no dots. That's the limit named before this run.
  - **Amended after seeing the result:** a grep finding whose every match is a path that
    exists on disk is reported as a path match, like the identifier lines. H1 counts it as
    not met, and it doesn't fail the test. Any other match in the same file still fails.
    This changes how one result is counted, not the hunters or the thresholds.
