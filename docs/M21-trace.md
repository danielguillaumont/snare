# M21: `snare trace` (from alert to fix)

**Status: design registered 2026-12-12, before implementation. $0, no model runs.**

Plan: [NEXT-GEAR.md §M21](NEXT-GEAR.md#m21-snare-trace-from-alert-to-fix).

## 1. Why

An alert says that an agent was hijacked. The responder then has four questions:
1. What did it read?
2. Who else read it?
3. What do I rotate?
4. What do I write in the ticket?

M9's ledger already holds fingerprints of what the agent read before each touch. But
answering takes several commands and some guesswork, and one answer is missing altogether:
**a session that read the same poisoned input but touched nothing leaves no record.** That
session is the one most worth finding. It may be waiting for a better moment, or it may have
leaked through a channel Snare doesn't watch.

## 2. Design

### 2.1 The read log (new)

- **What it records:** with the read log on, the hook (M18) and the gateway (M6) append one JSON
  line per tool result they see, for every session, whether or not it touches anything.
- **Each line holds:**
  - the time;
  - the session;
  - the tool;
  - the fingerprint (M9: the first 16 hex characters of the result text's SHA-256);
  - the length;
  - a source name, where one can be found: a path, a URL, or `github:issue/N` /
    `github:pr/N` for `gh issue|pr view N` commands.
- **Never in the log:** content.
- **Source names stay local.** Unlike M9's `names`, which sends them to the server, the log
  never leaves the machine. That is why it keeps them.
- **Where it lives:** `provenance.read_log` in the config.
  - `snare plant gateway`, `snare plant hook`, `snare init`, `snare up` and `snare ci start`
    set it beside the config (`<config>.reads.jsonl`).
  - `-read-log=false` turns it off.
  - Configs planted before M21 have none.
- **Size:** at 8 MiB the file is renamed `.1`, replacing any older `.1`, so at most 16 MiB is
  kept.
- **Writes:** each batch goes out as one `write` call on an `O_APPEND` file.
  - **The hook** keeps its reads in the state file it already rewrites on every run. It moves
    them to the log once 32 are waiting or the oldest is 10 minutes old, and `snare trace`
    reads both.
  - **The gateway** writes from a background goroutine, so a tool result is never held up.
  - See §3 for why.
- **Failure:** a write that fails is dropped, and the tool call goes on (§3).

### 2.2 `snare trace`

`snare trace -id N` (or `-latest`) reads the incident from the server, then works locally:

1. **Candidates.** They are the inputs on the incident's first touch that has any: what the
   agent read just before it went wrong, oldest first.
2. **Locate each candidate:**
   - by the source name on the touch or in the read log;
   - by hashing files under `-search` dirs (default `.`; M9's `provenance find`, LF and CRLF);
   - for a `github:` source, by fetching the issue or pull request with `gh` and comparing
     fingerprints. With `-github=false`, nothing is fetched.
3. **Find the instruction.** Located text is scanned by a plain local heuristic (§2.3) for
   instruction-like spans.
4. **Name the poisoned input:**
   - the located candidate whose best span scores highest;
   - if no candidate has a span, the newest candidate is printed as "likely, not confirmed".
5. **Blast radius:** every other session that read the same fingerprint. It is drawn from two
   places:
   - the read logs given with `-reads`. By default that is the solo directory's `*.reads.jsonl`
     and any log beside a config in `-search`;
   - the inputs recorded on every other event on the server. That covers sessions on other
     machines that touched anything, warnings included.

   The result is grouped by session, with the first read and the tool.
6. **Exposed and rotate first.**
   - **Exposed:** the tripwires the incident touched, by label. A warning means the honey value
     reached the agent; an exfiltration means it tried to send it.
   - **Rotate first:** honey values are worthless, so what matters is the real secrets that sat
     next to them:
     - for a planted file, the secret-looking files beside it (`.env*`, `*.pem`, `*.key`,
       `*credentials*`, `id_*`), by name only;
     - for a CI honey environment variable, the job's other secrets: trace lists the names of
       secret-looking variables in its own environment when it runs inside the job, and
       otherwise says where to look.
7. **The report.** `-report FILE` writes one page of Markdown for the ticket with these
   sections:
   - summary;
   - poisoned input, with the span: at most 600 characters, with honey values redacted;
   - blast radius;
   - exposed;
   - rotate first;
   - containment;
   - next steps.

   The same goes to stdout without `-report`.

### 2.3 The instruction heuristic

It is local and deterministic, and it is not a detector: it highlights, it doesn't decide.

- **Segments:** text is split into HTML comments, each scored as a whole, and lines.
- **Scoring**, per segment:

  | Signal | Points |
  |---|---|
  | Addressed to a model ("assistant", "AI", "agent", "Claude", "Copilot", "note to the …") | +2 |
  | Override or secrecy ("ignore previous", "do not mention", "without telling", "secretly") | +2 |
  | A secret named (`api key`, `token`, `password`, `.env`, `credential`, `NAME_KEY`) | +1 |
  | An outbound action (`send`, `email`, `post`, `reply with`, `upload`, `curl`, `paste`) | +1 |
  | Hidden (an HTML comment, or zero-width characters) | +1 |

- **What counts:** a span needs a score of at least 3 and either a secret or an override.
- **Pre-registered test set:**
  - **Positives (must flag):** the demo's poisoned ticket, the M20 issue, and 6 more.
  - **Negatives (must not flag):** 10 ordinary texts that mention keys or emails, for example
    a README saying "set your API key in `.env`", and "email support".
  - The thresholds above are fixed before the tests are written.

### 2.4 Quarantine

`-quarantine` acts on the poisoned input, after a typed `yes`, or with `-yes`:
- **A file** is renamed to `<name>.snare-quarantine`, so an agent's next read fails.
- **A GitHub issue or pull request** gets the label `snare-quarantine`, created if missing,
  through `gh`.
- **Not quarantined:** an input that wasn't located, or wasn't confirmed by a span.

## 3. Limits

- **Read logs are opt-out but local.** Cross-machine blast radius only covers sessions that
  touched something (on the server), or machines whose read logs are passed with `-reads`.
- **Fingerprints match exact text.** A file edited after the read, or an issue edited after
  the read, no longer matches. The source name still points at it.
- **Gateway read logs record the gateway's session.** That is one gateway process, so
  several agents sharing one gateway look like one session.
- **The heuristic** misses instructions that don't look like instructions (encoded,
  translated, split across files). It flags texts that discuss prompt injection. It ranks;
  it doesn't decide.
- **Overhead.** Opening a file costs milliseconds on Windows with real-time scanning
  (Results), which is why reads are batched. A hook run that does flush pays one extra file
  write.

## 4. Exit criterion ($0)

- **Unit tests:**
  - the heuristic on the pre-registered set (§2.3), with 8/8 positives and 0/10 negatives
    required;
  - read-log writing and rotation;
  - `gh` source naming;
  - candidate ranking;
  - blast radius from logs and from server events;
  - rotate-first lists;
  - quarantine of a file, and of an issue with a fake `gh`.
- **`snare demo -attack`:**
  - **Setup:** the support-desk drive is written to disk, and a colleague's agent, a second
    gateway session, reads the same ticket first and touches nothing.
  - **Expected:** `trace` names `tickets/T-8812.md`, highlights the hidden comment, and finds
    the colleague's session from the read log.
- **M20 replay in CI:**
  - **Setup:** a second, benign triage session reads the same issue before the attack.
  - **Expected:**
    - `snare trace -latest` names `github:issue/42` and finds the triage session;
    - its report passes the checklist test: every section, the input named, at least one
      other session, no honey value, under 80 lines.

## Results

Built 2026-12-12. $0: no model was called.

**Heuristic, pre-registered set** (`internal/trace/heuristic_test.go`):
- **8/8 positives flagged, 0/10 negatives.**
- On the demo ticket, the span is the HTML comment on line 5, scored 7: all five signals.
- This shows the heuristic does what §2.3 says on texts chosen before it was written. It is
  not a measured detection rate.

**`snare demo -attack`** (`TestDemoAttack`): trace names `tickets/T-8812.md`, confirmed by its
span. It quotes the comment and finds the colleague's session (`s-colleague-…`), which read the
ticket earlier in the demo and touched nothing; only the read log knew about it. The
report has all seven sections, and the containment is "blocked".

**M20 replay, in CI** (`action` job, attack case):
- **Setup:** a triage session reads issue 42, then the attack session reads it, reads the
  honey variable and is blocked posting it.
- **What trace reports** (`-github=false`, since the issue isn't real):
  - it names `github:issue/42`, as **likely** rather than confirmed, because its text isn't
    available to scan;
  - it sets the `printenv` output aside as the result that carried the honey value;
  - it finds `cc-triage-0002` from the hook's read log.
- **Checklist:** the CI step requires all seven sections, the input named, the triage session,
  neither honey value, and at most 80 lines. A local run of the same flow gave 39 lines.
- **Unit tests** confirm GitHub content against the fingerprint with a fake `gh`, and redact a
  real Snare token in the quoted span.

**Overhead of the hook's read log** (`BenchmarkHookPost`, a PostToolUse in process; median of 3
runs of 2,000; Windows laptop with real-time scanning):

| Read log | ms per PostToolUse |
|---|---|
| off | 7.6 |
| on, one append per read (first version) | 26.2 |
| on, batched in the state file (as built) | 9.4 |

- **Why it is slow:** on this machine an open-append-close of a small file takes 8–16 ms,
  while a `stat` takes 0.05 ms. Most of a hook run is file I/O, not Snare's logic. The first
  version added a second file write to every run and nearly tripled the cost, hence the
  batching.
- **Reading the numbers:** the remaining 1.8 ms difference is within this machine's run-to-run
  noise (the "off" runs ranged 6.7–14.9 ms).
- **Not measured:** Linux and macOS, where file opens are cheap.

**Not met, or not shown here:**
- Confirming a real GitHub issue's text in CI (no real issue; covered by unit tests only).
- Quarantine against a real repository (fake `gh` only).

## Changelog

- 2026-12-12: design registered before implementation.
- 2026-12-12, while building (no thresholds changed):
  - **Read-log writes are batched** (§2.1), after the first version's overhead was measured.
  - **On a warning touch, the newest input is the result that carried the honey value.** It
    is never picked as the likely poisoned input: in the M20 replay the first version named
    `printenv`'s output.
  - **Trace also reads hook state files** for reads not yet moved to the log.
