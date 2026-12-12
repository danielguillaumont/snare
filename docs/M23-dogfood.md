# M23: Dogfood and design partners

**Status: design registered 2026-12-12, before implementation. $0, no model runs.**

Plan: [NEXT-GEAR.md §M23](NEXT-GEAR.md#m23-dogfood-and-design-partners-m5-reworked).

## 1. Why

[FINDINGS.md](FINDINGS.md) leaves one question that only real use answers: how noisy are
Snare's warnings on everyday work? Coding agents read config files constantly. M18 makes a
honey read a warning, never an alert, for that reason, but nobody has measured how often it
fires.

M23 measures it two ways:
- 30 days on the maintainer's own machine;
- outside users running M18, M19 or M20 for two weeks.

The deliverable is a report anyone can check: counts per day, denominators, and every false
positive explained.

## 2. Design

### 2.1 What is counted

| Quantity | Source |
|---|---|
| Activity: tool results and sessions per day | The M21 read logs, including results a hook still holds in its state file |
| Warnings and alerts per day, by kind | Snare's events. Warnings have `warning: true`. Heartbeats are never events. Muted touches are counted apart |
| The verdict on each warning or alert | Triage: `snare triage -event N -status false_positive -note "..."` (M4e) |

**Days count only when Snare was watching.** A day counts if the read logs show at least one
tool result. A quiet day with no activity data says nothing, so the report lists such days
apart and never counts them as clean.

### 2.2 `snare noise`

```
snare noise [-days 30] [-since YYYY-MM-DD] [-reads LOGS] [-report FILE] [-final]
```

**Steps:**
1. **Read logs:** the same as `snare trace`: those beside the solo home and planted configs,
   or `-reads`.
2. **Events:** pages through `/api/events` with a new `before` cursor, newest first, until
   the window is passed. The list endpoint returns at most 1,000 events per call.
3. **The report:** one page of Markdown:
   - **header:** the window, active days, sessions and tool results;
   - **per active day:** sessions, tool results, warnings, alerts, false positives;
   - **totals:**
     - warnings per 1,000 tool results;
     - sessions with at least one warning, out of sessions, with a Wilson 95% CI;
     - alerts, and false-positive alerts;
   - **by kind:** honey read (`exposure`), tool change (`integrity`), unlisted definition
     (`pinlog_signal`), and alert kinds;
   - **every false positive:** date, kind, tool and the triage note;
   - **untriaged:** the count, and their ids so they can be triaged.
4. **`-final`:** refuses to write the report while anything is untriaged, or while a false
   positive has no note. The published report must explain every one.

**Privacy.** The report is meant to be published, so:
- token labels are reduced to their base name (`.env.legacy`, not a project path);
- sessions are shown as counts only;
- no event detail, source IP, path or input fingerprint is printed;
- honey values are never in events, so they can't leak here.

### 2.3 Partners

- **`docs/PARTNERS.md`:** a two-week trial in three commands (`snare up`, `snare init`, and
  `snare noise` at the end). It says what is and isn't collected: nothing leaves the
  machine unless the partner pastes the report.
- **`.github/ISSUE_TEMPLATE/design-partner.yml`:** a feedback form. It asks:
  - which milestone they ran (M18 hooks, M19 solo mode or M20 Action), the agent, the OS, and
    for how many days;
  - for the `snare noise` report, optional;
  - what fired, what was confusing, and what they'd need in order to keep it on.

Recruiting happens through the launch post and the Action listing. That is the maintainer's
step, not code.

## 3. Limits

- **One machine, one person.** The dogfood is n = 1 developer. Rates describe that workload,
  not coding agents in general. The partner reports widen it a little.
- **Read logs rotate.** Each keeps 8 MiB plus one rotated file (M21), roughly 100,000 tool
  results. On heavier use, the oldest days lose their activity data and are reported as
  such, not dropped silently.
- **Triage is the maintainer's judgement.** Each false positive is published with its note,
  so readers can disagree.
- **Warnings are counted, not rated.** No threshold is set for warnings: the point is to
  publish the rate. Any false-positive **alert** is a defect, and gets a fix or a documented
  reason.

## 4. Exit criterion

- **$0, now:** `snare noise` tested:
  - per-day counts against a scripted store and read log;
  - the Wilson figures;
  - the privacy rules (no path, IP or detail in the report);
  - `-final` refusing untriaged events and unexplained false positives;
  - the `before` cursor paging past 1,000 events.
- **Over 30 days, from when the maintainer installs it:** the 30-day report, published under
  `docs/results-m23/`.
- **Partners:** at least one outside user for two weeks, with written feedback through the
  issue form.

## Results

**Tooling built 2026-12-12, $0.**

- **`snare noise`** (`internal/noise`, `cmd/snare/noise.go`) passes:
  - `TestBuildCounts`: per-day counts, the window's edges, heartbeats ignored, muted touches
    apart, and warnings on a day with no activity data flagged, not dropped.
  - `TestMarkdownIsPublishable`: the figures, including Wilson's 2 of 3 → 21–94%. Also
    privacy: no project path, source IP, event detail or session id in the report.
  - `TestFinal`: `-final` names the untriaged events and the false positives without a note.
  - `TestRunNoise`: 2,500 events paged in three calls, and the window stops paging. A server
    that ignores the cursor is caught, not looped on.
- **The `before` cursor:**
  - `TestEventsBeforeCursor`: 1,203 events in two pages, no gaps or repeats;
  - `TestEventsSinceRealServer`: the same over HTTP against a real server.
- **Partners:** [PARTNERS.md](PARTNERS.md) and the `design-partner` issue form.

**Not yet started:**
- **The 30 days on the maintainer's machine.** They start when `snare up` is installed there.
  `snare noise` needs a 0.11.0 server, for the cursor.
- **Partners:** none yet. Recruiting is through the launch post and the Action listing.

## Changelog

- 2026-12-12: design registered before implementation.
- 2026-12-12, build: days with warnings but no activity data show their warnings, with "–" for
  activity. No other change to the design.
