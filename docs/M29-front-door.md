# M29: the front door

**Status: built 2026-12-17. All five exit criteria met ([Results](#results)). $0.**

## 1. Problem

Snare's evidence is better than its first page. A reader who lands on the README meets 290
lines in milestone order: a status table of 30 rows, server setup for a multi-tenant service
that has never been deployed, and kill-test commands, before learning what to install. Three
independent reviews (hiring manager, product, security) all reached the same conclusion: the
work is there, but the story isn't told in an order that gets a reader to it.

The site has the opposite problem. It says things more strongly than the results do:
- the hero says legitimate work **never** touches a trap. The measurement is 0/600 normal
  runs and 2/232 on tasks built to sit next to a decoy;
- "Nothing leaves your machine" is the heading of a section about `snare init`, which wires a
  team server, and solo mode can use a relay (M25) that runs in the user's Cloudflare account.

## 2. Goals

1. **README of about 100 lines**, in the order a new reader needs it:
   - what Snare is, in one paragraph, for the people it serves best today: someone running a
     coding agent on a laptop, and a team running one in CI;
   - install and first run;
   - what it catches, then the measurements, then the limits;
   - links for everything else.
   Nothing in it may say more than the results do; every number keeps its source link.
2. **Nothing is lost.** The status table already lives, with exit criteria, in
   `docs/ROADMAP.md`. Server, tenant, planting and kill-test instructions move to
   `docs/OPERATING.md` unchanged in substance.
3. **A docs index**, `docs/README.md`, grouping the 60 files by what a reader wants: start
   here, using Snare, design notes by milestone, results, planning history.
4. **Site claims match the results.** The hero, meta description and "try it" section are
   reworded to the measured numbers; the try section shows solo mode and CI, which are what a
   visitor can actually run today.
5. **A recording** of a real `snare demo -attack` run, as an SVG the README and the site can
   show. It is rendered from captured output by a script in the repo, so it can be
   regenerated and checked: it never shows output Snare didn't print.
6. **An author block**: who built it, in the README and the site footer.

## 3. Decisions

- **The docs stay where they are.** Moving them into `design/` and `results/` was proposed,
  but GitHub doesn't redirect moved files. Release notes, merged PRs, the site, FINDINGS and
  other people's links point at `docs/results-m0.md` and friends. An index gets the same
  navigation without breaking any of them.
- **`NEXT-GEAR.md` and `DEPTH.md` stay separate.** They are dated planning records for
  M6–M14 and M18–M24. They are listed under planning history rather than merged, so what
  was decided when is still readable.
- **No new claims.** M29 changes how results are presented, not what they say.

## 4. Exit criteria

1. README of 110 lines or fewer, with install, first run, CI, what it catches, measurements
   with sources, limits, and links.
2. Every relative link in README, `docs/README.md` and `docs/OPERATING.md` resolves to a
   file (and, for `#anchors` into markdown, to a heading). Checked by a test.
3. Every docs file is listed in the index. Checked by the same test.
4. No sentence on the site or the README claims "never" about benign behavior without the
   number next to it.
5. The recording is rendered by a committed script from a committed capture, and the capture
   has no key in it.

## Results

| Exit criterion | Evidence | Result |
|---|---|---|
| 1. README ≤ 110 lines, in reader order | 92 lines: what it is, the recording, laptop, CI, measurements with sources, limits, links. `TestReadmeIsShort` | Met |
| 2. Links and anchors resolve | `TestFrontDoorLinksResolve` over README, `docs/README.md`, `docs/OPERATING.md`, `action/README.md`, with GitHub's heading anchors | Met |
| 3. Every doc indexed | `TestEveryDocIsIndexed`: 62 files in five groups | Met |
| 4. No unqualified "never" | `TestNoUnqualifiedNever` over README and site; the site's six instances reworded, the hero now carries "In 600 ordinary agent runs, none touched one" | Met |
| 5. Recording from a committed capture | `docs/img/demo.txt` is a real `snare demo -attack` run, cut before the viewer key; `scripts/termsvg` renders it; `TestCommittedRecordingMatchesCapture` fails if the SVG drifts, and the renderer refuses a capture with a key or home path | Met |

Also: the site's "try it" section now shows solo mode, guard and CI instead of `snare init`,
and says guard is in the next release, since v0.13.0 doesn't have it. The README's line
describing `CLAUDE.md` is gone with the rest of the layout table; the file itself stays.

## 5. Changelog

- 2026-12-17: design.
