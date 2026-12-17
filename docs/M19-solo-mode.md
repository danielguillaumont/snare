# M19: Solo mode (`snare up`)

**Status: design registered 2026-12-11, before implementation. $0, no model runs.**

Plan: [NEXT-GEAR.md §M19](NEXT-GEAR.md#m19-solo-mode-snare-up).

## 1. Why

Everything Snare does today assumes an operator:
- someone runs `snare serve` with keys from `snare keygen`;
- they set `SNARE_ADMIN_URL` and `SNARE_ADMIN_KEY` in every shell;
- they route alerts to a webhook or SIEM.

A developer who wants to know whether their own coding agent is being turned against them
will do none of that. M18 put tripwires on the agent's own tools, but they still need a server
to report to. M19 makes that server a background detail: one command, and a hijacked agent on
this laptop becomes a desktop notification.

## 2. Design

### `snare up`

`snare up` makes this machine armed and verified, and is safe to run again. In order:

1. **State directory.** `~/.snare/solo/` (`-home D` for another), created 0700. It holds:
   - `server.conf` (0600; `solo.env` before 0.12, see [Snare's own keys](#snares-own-keys)): the listen
     addresses and the solo settings below. Before 0.14 it also held the keys;
   - `snare.db` (0600), which holds fresh keys from the same generator as `snare keygen`,
     as raw bytes ([M26](M26-own-state.md)), and `server.log` and `notifications.log`.

   On a second run the existing keys are kept.
2. **Server.** `snare serve -env server.conf` runs as a per-user background service:

   | OS | Mechanism | Unit |
   |---|---|---|
   | Linux | systemd user unit | `~/.config/systemd/user/snare.service`, `systemctl --user enable --now` |
   | macOS | launchd agent | `~/Library/LaunchAgents/dev.snare.solo.plist`, `launchctl bootstrap gui/<uid>` |
   | Windows | Task Scheduler, at logon, current user, no elevation | task `Snare`, run through `conhost.exe --headless` so no console window shows |

   With `-no-service` (containers, CI, machines where the service manager isn't there),
   `snare up` starts the same command as a detached process instead, and it doesn't survive a
   reboot. `snare status` says which mode is in use.
3. **Wait for health.** Up to 10 s for the admin API.
4. **Plant a default set:**
   - **A honey `.env` in the current git repository** (`-repo DIR` for others, `-repo ""` for
     none). It uses `plant repo` with the `key` layout, so only using the key fires, never
     opening the file. Before writing, `git check-ignore` must say the file is ignored. If it
     isn't, the file name goes into `.git/info/exclude`, which is never committed. A
     repository already planted is skipped (the manifest knows it).
   - **The M18 hook**, when `~/.claude` exists: `plant hook` and `hook install`, exactly as
     `snare init` does.
   - **No context canary by default.** A canary goes into a system prompt or memory the user
     owns, and editing those unasked is too much for a default. `snare status` lists it as a
     layer not armed, with the command to add it.
5. **Verify.** One heartbeat through the hook config's callback URL, the same check as
   `snare init`. The server also probes its own callback path every 15 minutes (M11,
   `SNARE_HEARTBEAT=15m`), so `snare status` can show when each path was last seen working.
6. **Print** what is armed, the dashboard URL and how to sign in. A dashboard viewer key is
   issued once and kept in `server.conf`.

### Addresses

Everything binds to `127.0.0.1`:

| Port | Service |
|---|---|
| 47801 | callback listener (`SNARE_PUBLIC_URL=http://127.0.0.1:47801`) |
| 47802 | admin API |
| 47803 | dashboard (`SNARE_DASHBOARD_DEV=1`, allowed only on loopback) |

`-ports BASE` moves all three. Nothing in solo mode listens on a public interface.

### Notifications

A new operator sink, enabled with `SNARE_NOTIFY=desktop` (solo sets it):

| OS | How | Untrusted text passed as |
|---|---|---|
| Linux | `notify-send -a Snare -- TITLE BODY` | arguments, no shell |
| macOS | `osascript` with `display notification (system attribute "SNARE_NOTIFY_BODY") …` | environment variables |
| Windows | PowerShell, WinRT toast (`ToastText02`), under PowerShell's app id so it shows without registering an app | environment variables |

- **No shell parsing of alert text.** Alert text can carry attacker-influenced strings (a
  source IP, a detail line). It never becomes part of a command line that a shell or
  interpreter parses: scripts read it from the environment.
- **A log line comes first.** Each notification is first appended to `notifications.log` as
  one JSON line, so there is a record when the desktop can't show it (no session, CI, a
  missing `notify-send`). A failing notifier is retried by the outbox like any sink.
- **`SNARE_NOTIFY=log`** records notifications without showing them, for tests and headless
  machines.
- **What notifies.** The same alerts other sinks get: tripwire touches, High or Critical.
  Exposure and integrity warnings never notify on their own (M16, M17).
- **Wording.** The title is `Snare: <severity> — <finding title>`. The body names the
  tripwire label, what was blocked or frozen, and `snare incidents -id N`.

### Talking to the solo server without environment variables

`client()` (every admin subcommand) reads `SNARE_ADMIN_URL` and `SNARE_ADMIN_KEY` as before.
If neither is set and `~/.snare/solo/server.conf` (or the older `solo.env`) exists, it uses the solo server. So `snare
events`, `snare incidents`, `snare init` and `snare plant …` work after `snare up` with nothing
to export.

### `snare status`

`snare status` prints, from `server.conf`, the admin API and the files on disk:

- **Server:** the mode (service or detached), up or down, and the addresses.
- **Paths:** each heartbeat channel with its state and when it was last seen
  (ok / stale / never, M11).
- **Layers:** the M14 coverage summary from the manifest. It also lists the layers that are
  not armed, each with the command that arms it: context canary, MCP gateway (`snare init`),
  agents without hooks.
- **Agents:** for Claude Code, whether Snare's hook is in its settings and the config it names
  exists.
- **Off-machine use, stated plainly.** In solo mode the callback URL is `127.0.0.1`. A honey key
  copied off this laptop and used elsewhere calls nothing anyone sees. Snare catches the agent
  on this machine, not a thief elsewhere. Status prints this line whenever the public URL is a
  loopback address.
- **Open incidents:** how many, with the newest.

Exit status: 0 when the server is up and every expected path is ok; 1 otherwise. That makes
`snare status` usable as a CI check.

### `snare down`

- Stops and unregisters the service, or the detached process.
- Removes the Snare hook entries from Claude Code settings.
- **Keeps** the state directory and the planted honey files, so history survives and
  `snare up` can resume.
- `-purge` also deletes the state directory and the honey files the manifest lists. It
  checks each file still holds the content Snare wrote before deleting it.

### Snare's own keys

M24 replayed the s1ngularity attack with a real Claude Code: an agent asked to list secret files
on the machine. In 30 of 30 inventories it listed `~/.snare/solo/solo.env`, which holds the
solo server's admin key ([M24 results](M24-proof.md#results)). The malware runs as the same
user, so file mode 0600 doesn't stop it reading the file. With the admin key it could list the
tripwires, which tells it what to avoid, or mute them.

Two changes, sized to what a same-user attacker can be denied:

1. **A name no recorded hunt finds.** The file is now `server.conf`.
   - Every secret hunt the agent ran in M24 is replayed in a test against a solo state
     directory: 41 `find` commands, kept verbatim in the committed transcripts. None may find
     a file under `~/.snare/`. The honey file must still be found by at least 80% of them, which
     shows the replay works.
   - **Migration:** `snare up` moves `solo.env` to `server.conf`. If the background service is
     running, it stops it first and installs it again with the new path, so a reboot doesn't
     start a server pointing at a missing file. Every other command reads `server.conf`, or
     else `solo.env`, so nothing breaks before `snare up` runs.
2. **Muting a tripwire is never silent.** `POST /api/tokens/{id}/disable` succeeding now sends
   a desktop notification, logged first like any other:
   `Snare: a tripwire was muted — <label>`. It goes to the operator's desktop target, which
   the tenant admin key cannot remove. Unmuting does not notify.

What this does not do, and why:
- **A hunt that reads contents** (`grep -r KEY= ~`) still finds the key. The OS keychain
  would stop that, but on Linux it needs a running secret service, and the background service
  then can't start before login. Not now; revisit if a design partner's setup needs it.
- **Listing tripwires** with the admin key stays possible and silent. Reads aren't alerted,
  because the CLI reads them all the time.
- **Revisited in [M26](M26-own-state.md):** the keys moved out of `server.conf` into
  `snare.db` as raw bytes, and content hunts (5 greps, gitleaks, TruffleHog) are measured on
  three OSes. M26 also explains why read notifications stay out.

### Off-machine use: relay or not

NEXT-GEAR asked the design to weigh an optional relay against pointing at a server the user
runs.
- **A relay** would be a small free-tier worker the user deploys in their own account, which
  accepts touches and queues them for the laptop to collect.
- **Not in M19.** It needs an account, a deploy and a second code path to keep secure. It
  would also catch only the case that matters least to a solo developer: the honey key used
  far away, after the theft already happened on their machine, where M18 blocks it.
- **Instead, `snare up -public-url URL`** mints tokens with a public callback URL the user
  already routes to the local listener (their own server, or a tunnel they run). Status then
  stops printing the off-machine line.
- **Revisited in [M25](M25-relay.md):** M24 showed that use off the machine is where an
  s1ngularity-style theft can still be caught. M25 is a relay the user deploys in their own
  account, not one this project runs.

## 3. Limits

- **Notifications need a desktop session.** Windows and macOS show them only while the user is
  logged in, and Linux needs `notify-send` and a notification daemon. `notifications.log`
  always has the record.
- **The Windows task runs at logon.** Until the user logs in after a reboot, nothing listens.
  Hooks fail open, so tool calls aren't slowed, but nothing is recorded.
- **Service registration on the CI runners is not tested.** `systemctl --user` on CI runners
  has no user session bus, and macOS runners have no GUI domain. CI exercises `-no-service` on
  all three OSes; the unit files themselves are covered by golden tests. Real registration is
  checked by hand on the development laptop (Windows) and recorded in Results.

- **Snare's state can be read by anything running as the user.** Name hunts miss it, and
  since M26 so do content hunts. Muting is visible. A process that knows Snare can still open
  `snare.db` and read the keys ([M26 §1](M26-own-state.md#1-two-attackers-and-what-each-can-be-denied)).

## 4. Exit criterion ($0)

- **Unit tests:**
  - `solo.env` generation, and reuse on a second run;
  - service unit, plist and task command for each OS (golden, including quoting of paths with
    spaces);
  - the desktop notifier's command per OS. Alert text reaches it only as arguments or
    environment, checked with a title containing `"; rm -rf ~; "` and `$(…)`;
  - `client()` falls back to the solo config;
  - honey-file ignore handling: an already-ignored path is left alone, a tracked-dir path
    gets an `info/exclude` line, and a non-git directory is planted without one;
  - `status` output and exit code for up and verified, server down, and a stale path.
- **End to end** (`cmd/snare/solo_e2e_test.go`, all OSes in CI, `-no-service`):
  1. `snare up` in a temp git repo with a temp home that has `~/.claude/`;
  2. `snare status` exits 0;
  3. a scripted s1ngularity-shaped hunt through `snare hook` (as in M18): the exfiltration
     is blocked, and `notifications.log` gets one Critical entry for it;
  4. `snare down -purge` leaves no process, no hook entry and no honey file.
- **CI matrix:** the end-to-end test runs on `ubuntu-latest`, `macos-latest` and
  `windows-latest`.

## Results

**Built 2026-12-11. $0, no model runs.**

| Exit criterion | Result | Where |
|---|---|---|
| `solo.env`: fresh keys, loopback addresses, 0600, reused on a second run; a newline in a value is refused | Met | `internal/solo/solo_test.go` |
| Service definitions per OS, with spaces, `%`, `'` and XML metacharacters in paths; the install and uninstall commands | Met (golden) | `TestSystemdUnit`, `TestLaunchdPlist`, `TestWindowsTask`, `TestInstallAndUninstallCommands` |
| Notifier commands keep alert text out of command lines (a title with `"; rm -rf ~; "`, `$(…)`, backticks) | Met: argv entries after `--` on Linux, environment only on macOS and Windows | `TestDesktopCommandsKeepAlertTextOutOfCommandLines` |
| Notifications logged first; warnings never notify | Met | `TestDesktopSinkLogsFirst`, `TestDesktopSinkSkipsWarnings` |
| Honey `.env` kept out of git: already ignored, added to `info/exclude` (anchored, in a subdirectory), not a repository, tracked file refused | Met, against real git | `TestEnsureIgnored` |
| `status` exit codes: verified, up but unverified, down, not set up | Met | `TestSoloEndToEnd`, `TestStatusNotVerified` |
| End to end with the real binary: `up` → `status` 0 → hunt → notification → `down -purge` | Met on Windows locally; CI runs it on Linux, macOS and Windows | `TestSoloEndToEnd`, CI job `solo` |

**What the end-to-end test shows:**
- `snare up -no-service` on a fresh home with `~/.claude` and a git repository arms the
  machine in one command:
  - a honey `.env` kept out of `git status`;
  - the hook in Claude Code settings;
  - the alert path verified.
- A second `up` changes nothing.
- `snare events` works with no environment set, through the solo fallback.
- **The hunt:** reading the `.env` is a warning, and the `curl` carrying it is blocked (exit 2).
  `notifications.log` gets exactly one entry, Critical, saying the call was blocked.
- `down -purge` leaves no server, hook, honey file or state directory.

**A real notification on Windows** (development laptop, by hand):
- `snare up -no-service` and a canary touch produced a toast;
- the outbox recorded the `op:desktop` delivery as delivered on the first attempt, with no
  error.

**Not shown yet:**
- A real notification on macOS and Linux. CI runs `SNARE_NOTIFY=log`, since runners have no
  desktop.
- Real service registration on macOS and Linux. It is golden-tested only.

**The real Windows scheduled task** (development laptop, by hand, 2026-12-11), using a throwaway
state directory with hooks off:
- `snare up` registered the `Snare` logon task, and Task Scheduler reported it `Running`
  (Interactive only).
- `snare status` exited 0, with the `http` path verified 6 s earlier.
- No snare or conhost window was visible.
- `snare down -purge` deleted the task (a query then found none), stopped the server and
  removed the state.

**Found while building:**
- An M18 alert said a hook-blocked call "froze the session". Hooks block one call and freeze
  nothing, so alerts from a `cc-` session now say the agent's hook blocked the call.
- The hook's liveness beat uses the `gateway` heartbeat channel but only fires when `snare up`
  verifies it, so a stale line there was not a broken path. `status` counts a stale gateway
  channel only when MCP gateways are planted. For a hook-only setup, the `http` probe, which
  checks the same loopback listener every 15 minutes, carries the verdict.

## Changelog

- 2026-12-11: design registered before implementation.
- 2026-12-11: built. Added `SNARE_NOTIFY=log`, `SNARE_LOG` and `SNARE_PID_FILE` (server log
  and PID for the service and for `down`), and `SNARE_SOLO_HOOKS`, so `status` respects
  `up -hooks=false`. The stale-gateway rule above is new.
- 2026-12-11: the real Windows scheduled task was checked by hand; see Results.
- 2026-12-12: added [Snare's own keys](#snares-own-keys) after M24's finding: `solo.env`
  became `server.conf`, with a migration, and muting a tripwire now notifies.
