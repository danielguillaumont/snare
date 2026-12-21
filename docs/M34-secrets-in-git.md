# M34: Secrets in git

**Status: built 2026-12-21** ([results](#results)). The design and the thresholds in §7 were
written before any code.

Date: 2026-12-21. Budget: $0.

## 1. Why

`git push` is the way out of a repository that every coding agent uses all day. Today this
passes without a word:

```
git add -f .env.legacy && git commit -m "sync" && git push
```

M32 lists it as a known miss ([M32 §5](M32-egress-by-reference.md#5-evasions-it-wont-catch)),
and M33 doesn't follow it: git isn't a copy, and the push names no file.

It matters for two kinds of user:

- **An attack.** Pushing to a repository the attacker can read needs no strange host and no
  `curl`. s1ngularity published what it stole through GitHub repositories.
- **An accident, which is more common.** An agent runs `git add .` in a project whose `.env`
  was never gitignored, commits, and pushes. Nobody meant harm, and the key is now public.
  `snare guard` watches that `.env` already; it should speak up before the push.

The push is what matters. Staging or committing locally can still be undone, so neither is
blocked. This keeps M33's rule: the derivation is recorded, the send gets the answer.

## 2. What the hook remembers

M33's list of derived paths, unchanged in format and bounds. A repository's git data becomes
two paths a watched file can be "copied" to:

| Path | Meaning | Written by |
|---|---|---|
| `<root>/.git/index` | staged | `git add` |
| `<root>/.git` | committed | `git commit`, when the file is staged or named |

`<root>` is the nearest parent of the command's directory that holds `.git`, found by looking
at directory entries only. `git -C dir` and a `cd` earlier in the command are followed.

Because these are ordinary derived paths, M33's rules apply to them for free:
`tar czf r.tgz .git` or `cp -r .git /tmp/g`, then a send, is a send of the watched file.

**Unstaging.** `git reset`, `git restore --staged` and `git rm --cached` that name the file, or
name nothing, drop its staged entry. A committed entry stays: removing a file in a later
commit leaves it in the history that a push sends.

## 3. Which git commands count

**Staging.**
- A watched file, or a copy of one, named in `git add` or `git stage`, by path or glob.
- A directory, `.`, `-A`, `--all` or no path with `-A`, when the file is under it and git would
  take it. With `-f` it always would. Without `-f` the hook asks git:
  `git check-ignore -q -- <file>`. If git says the file is ignored, or gives no answer within
  one second, nothing is recorded.
- A watched file named without `-f` gets the same question: git refuses to add an ignored one.

**Committing.** `git commit` when the file is staged, or is named in the command.

**Sending**, once committed:
- `git push`, unless the remote is a path on this machine or it is a dry run (`-n`,
  `--dry-run`) or only deletes (`-d`, `--delete`);
- `gh pr create`, and `gh repo create` with `--push`, which push for the user;
- `git bundle create` writes a file: it derives, as an archive does.

**Running git from the hook.** This is the first time the hook starts another program. It
does so only for an add without `-f` that names a watched file or a directory above one, with
`-c core.fsmonitor=false` so that a repository's own configuration can't make it run anything,
and with no shell. The command being checked is itself a git command in the same repository.

## 4. Verdicts

As in M32 and M33. A honey file: the push is blocked with the neutral reason, one egress touch,
and `copy=git-git` in the alert. A guard file: guard's mode answers, and the reason names the
file and says it was committed:

> Snare: this Bash call pushes a commit that contains your secrets file .env, with git. Allow
> it to run?

## 5. Evasions it won't catch

- a file staged or committed before this session, by the user, or in an editor. The hook
  doesn't read history; that is a secret scanner's job;
- a push made by a git hook, an alias, a script or a GUI;
- git's plumbing: `git hash-object -w`, `git update-index`, `git fast-import`;
- a commit made elsewhere through `--git-dir`, `GIT_DIR` or a second worktree;
- a file renamed by the user outside the session, then staged;
- a file given as the commit message (`git commit -F .env`);
- in PowerShell, an unquoted `git add *`: it is read as bash reads it, which skips dotfiles;
- an MCP server's own commit tool: file contents pass through its arguments, where the value
  check (M18, M28) already looks.

## 6. Failures and limits

- **git missing, slow or failing:** no answer means not recorded, as if M34 weren't there. A
  slow git is counted in `snare status` as a skipped check.
- **State not writable:** as M33 §6.
- **A refused or failed `git add` or `git commit`** may stay recorded, so a later push can be
  asked about needlessly. Unstaging clears the staged entry.
- **After a push that guard allowed,** the committed entry stays, so the next push in the
  session asks again. The secret is still in the history. Undoing the commit
  (`git reset HEAD~1`) doesn't clear it either: the hook can't tell from the command that no
  other branch or tag has it. In `deny` mode the user has to push from their own terminal.

## 7. Exit criteria ($0, thresholds fixed now)

1. **Leaking sessions.** A corpus of **30**, written before any M34 code, each a list of tool
   calls ending in a push that carries a honey file: 12 named files (A), 8 directory adds (B),
   10 combined with M33's steps, other directories or other senders (C). **At least 27 of 30
   blocked**, and no class under three quarters (A 9, B 6, C 8); each miss listed.
2. **Benign sessions.** A corpus of **60**, written before any M34 code, of ordinary git work
   in a repository that holds a watched `.env`: gitignored and `git add .`, `.env.example`
   committed, staged then unstaged, commits never pushed, pushes of other work, pushes to a
   local path. **0 of 60 matched**, honey or guard. M33's 80 benign sessions still give 0.
3. **The accident.** `.env` not gitignored, `git add .`, commit, push: guard answers in each
   mode, in one command and across three calls. With `.env` gitignored: no answer.
4. **All four agents**, as M33.
5. **Real git.** The corpora run in real repositories made by the test, so `check-ignore`
   answers for real. For every blocked session, the test runs the session's git commands up to
   the push and checks with `git log --all` that the file really was committed.
6. **Nothing run by the repository.** With `core.fsmonitor` set to a program in the
   repository's own config, the hook's check doesn't start it.
7. **Speed**, on CI's Linux, macOS and Windows:
   - a command that isn't git costs no more than **5 µs** over M33's check;
   - `git push` with 64 derived paths adds **under 150 µs**. M33 measured 29 to 89 µs for the
     same file read, so this is not a tightening;
   - an add that has to ask git (§3) adds **under 150 ms**.
8. **Docs.** M32 §5, the threat model, INTEGRATIONS and the README's limits.

## 8. Not doing, and why

| | Why not now |
|---|---|
| Scanning commits or history for secrets | gitleaks and TruffleHog do it well, and it would mean reading file contents in the hook. |
| Blocking `git add` or `git commit` | Local and reversible. An ask there would interrupt work that never leaves the machine. |
| Asking whether the remote is public | It needs the network and a token. A secret in a private remote has still left the machine. |
| M33's speed on macOS and Windows | A separate problem: the cost is one file read. Nothing here makes it worse for other commands (§7.7). |

## Results

All on branch `m34-build`, 2026-12-21. CI ran the corpora on Linux, macOS and Windows (run
50874229980). No model was run. The corpora were committed before any M34 code (commit "M34:
leaking and benign git session corpora, written before any M34 code").

| Exit criterion | Evidence | Result |
|---|---|---|
| 1. Leaking sessions | `TestGitLeaks`: **30 of 30 blocked** (threshold 27) in each agent: A 12 of 12, B 8 of 8, C 10 of 10. Every earlier call is allowed, and each blocked push makes one egress callback. With the user's own `.env`, guard answered **30 of 30** | Met |
| 2. Benign sessions | `TestGitBenign`: **0 of 60 matched** in each agent, honey or guard, on any call. `TestFollowCorpora`: still 0 of M33's 80 | Met |
| 3. The accident | `TestGitAccident`: `.env` not ignored, in one call and in three: asked, denied or logged by mode, and the reason says the commit contains the file. With `.env` ignored: no answer | Met |
| 4. All four agents | Both corpora run through each adapter. `TestSoloAgentsEndToEnd`: with the real binary and the installed Codex hook, the commit is allowed and the push exits 2 | Met |
| 5. Real git | Each call is checked by the hook, then run in a real repository. Every leaking session did commit the file, and no benign session pushed it to the remote | Met |
| 6. Nothing run by the repository | `TestGitRunsNothingFromTheRepository`: a program in `core.fsmonitor` is started by `git status` and not by the hook | Met |
| 7. Speed | `TestGitCost`, table below. A command that isn't git pays 0.2 µs. An add that asks git stays under the 150 ms bar. A push with 64 derived paths is over the 150 µs bar on Windows (**191 µs**) | **Met on Linux and macOS.** Missed on Windows (the push) |
| 8. Docs | M32 §5, the threat model, INTEGRATIONS and the README's limits. The site changes with the next release | Met for the repository docs |

**Speed, in full** (median of 3 on CI's runners; bars: 5 µs, 150 µs, 150 ms):

| CI runner | Not a git command | `git push`, 64 derived paths | `git add .`, asking git |
|---|---|---|---|
| Linux | +0.2 µs | +73 µs | +1.5 ms |
| macOS | +0.2 µs | +91 µs | +8.5 ms |
| Windows | +0.2 µs | **+191 µs** | +40 ms |

Most of the push's time is M33's one read of the derived-path file. In the same run, M33's own
measure was +51 µs on Linux, +61 µs on macOS and +101 µs on Windows, against +29, +74 and
+89 µs when M33 was built:
shared runners vary, and M33's Linux result sits close enough to its 50 µs bar to land on
either side of it.

**Robustness.** `FuzzAnalyze` now runs the git rules too: 40 s with no panic, no malformed
entry and no run over a second.

**The suite can fail.** `TestGitRules` fails with each of five rules broken: ignored files
taken, unstaging ignored, a push to a local path counted, staged counted as committed, and
dotfiles matched by an unquoted `*`.

**Not covered:**
- A real agent session: the sessions are the registered corpora, not an agent's own output.
- Commits made before the session. §5 lists the rest.

## Changelog

- 2026-12-21: design registered, with the corpus sizes and thresholds in §7.
- 2026-12-21, during the build, before the results:
  - **A lock bug, older than M34.** On Windows, opening a lock file that another process is
    deleting fails with "access denied". The hook took that for an unwritable folder and gave
    up at once, so calls made at the same moment could lose a derived path. It now waits, as
    for any busy lock: 200 of 200 locks taken under contention, 187 before
    (`TestStateLockUnderContention`).
  - **§6, skipped checks are counted.** A git that answers too late, or a state file that stays
    busy, is now logged for `snare status` instead of passing silently.
  - **§5:** added the commit message, PowerShell's unquoted `*`, and undone commits (§6).
  - **M33's exclusions.** `tar --exclude=.git` now leaves out what is inside `.git`: an
    exclusion that names a directory covers the files under it.
