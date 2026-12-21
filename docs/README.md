# Snare docs

Design notes are written before the code, and evaluation protocols before the run; results
files come after. Numbers in the README link to the files below.

## Start here

- [What we found](FINDINGS.md): every result in one page, including what didn't work
- [Architecture](ARCHITECTURE.md)
- [Threat model](THREAT-MODEL.md): what Snare defends against, and what it doesn't
- [Roadmap](ROADMAP.md): every milestone, its exit criterion and its state

## Using Snare

- M19 · [Solo mode (`snare up`)](M19-solo-mode.md): on a laptop
- M28 · [Guard the user's real secrets](M28-guard.md)
- M20 · [Snare for CI (a GitHub Action)](M20-ci-action.md)
- [Wiring Snare into the agents and tools you already run](INTEGRATIONS.md)
- [Operating Snare](OPERATING.md): running the server for a team or several tenants
- M21 · [`snare trace` (from alert to fix)](M21-trace.md)
- [Try Snare for two weeks](PARTNERS.md)

## Design notes, by milestone

What each milestone set out to build and why, with its results section once built.

- [Snare — product spec (v0.1)](SPEC.md)
- M1 · [Callback core: design](M1-callback.md)
- M2 · [Tripwire kit: design](M2-tripwire-kit.md)
- M4 · [Hosted Snare: tenants, SIEM export, dashboard, IaC](M4-saas.md)
- M4b · [Hardening and the placement advisor](M4b-hardening.md)
- M4c · [Alert reliability, observability and detection content](M4c-reliability.md)
- M4d · [Operator view, data at rest and measured capacity](M4d-operations.md)
- M4e · [Tripwire lifecycle, triage and first run](M4e-lifecycle.md)
- M4f · [Distribution, retention and integration](M4f-distribution.md)
- M6 · [Snare Gateway](M6-gateway.md)
- M7 · [Layers, stages and incidents](M7-incidents.md)
- M8 · [Containment (opt-in)](M8-containment.md)
- M9 · [Provenance: what the agent read before it touched a trap](M9-provenance.md)
- M10 · [Context canaries: a leaked system prompt or memory is a touch](M10-context-canaries.md)
- M11 · [Heartbeat: know a path works before an attacker tests it](M11-heartbeat.md)
- M14 · [First run, end to end](M14-first-run.md)
- M17 · [Tool integrity: a real tool's definition changed](M17-tool-integrity.md)
- M18 · [Agent hooks: tripwires on built-in tools](M18-agent-hooks.md)
- M22 · [Public pin log (shared tool integrity)](M22-pin-log.md)
- M23 · [Dogfood and design partners](M23-dogfood.md)
- M25 · [A public callback for solo mode (the relay)](M25-relay.md)
- M26 · [Snare's own state, out of a secret hunt's reach](M26-own-state.md)
- M27 · [Hardening from an adversarial review](M27-hardening.md)
- M29 · [The front door](M29-front-door.md)
- M30 · [Snare in Cursor and Codex](M30-agents.md)
- M31 · [Snare in GitHub Copilot](M31-copilot.md)
- M32 · [Egress by reference](M32-egress-by-reference.md)
- M33 · [Following the file](M33-following-the-file.md)
- M34 · [Secrets in git](M34-secrets-in-git.md)
- M35 · [Live check of the file rules](M35-live-check.md)
- M36 · [Archives as agents write them](M36-archive-misses.md)
- M37 · [File lists and names found again](M37-lists-and-lookups.md)
- M38 · [Process substitution, and the smaller misses](M38-process-substitution.md)
- M39 · [Copies in run-time folders](M39-copies-in-temp-folders.md)
- M40 · [Shell keywords, and copies removed](M40-keywords-and-removals.md)

## Evaluations: protocols, then results

Each protocol fixed its thresholds before the live run; later changes are in its changelog.

**Protocols**

- [Kill test — pre-registered protocol](killtest.md)
- M3a · [Detection evaluation: protocol and pre-registration](M3-detection-eval.md)
- M3a-fix · [Anti-fingerprinting: design and pre-registration](M3a-fix-antifingerprint.md)
- M3a-fix2 · [Screening the generated decoy names: design and pre-registration](M3a-fix2-name-screen.md)
- M3b · [Decoy safety screen: design and pre-registration](M3b-decoy-screen.md)
- M3c · [Snare inside AgentDojo: design and pre-registration](M3c-agentdojo.md)
- M12 · [Adaptive deception: traps in the agent's own vocabulary](M12-adaptive-deception.md)
- M13 · [Proof: Snare in depth](M13-proof-in-depth.md)
- M13b · [A smaller default decoy set](M13b-default-decoy-set.md)
- M15 · [Measure detection where harm happens](M15-harm-eval.md)
- M16 · [Early warning: a honey value reached the agent](M16-early-warning.md)
- M24 · [Proof, s1ngularity in the lab](M24-proof.md)

**Results**

- [M0 results: the kill test](results-m0.md)
- [M3a results — detection of credential-hunting agents](results-m3a.md)
- [M3a-fix results — anti-fingerprinting](results-m3a-fix.md)
- [M3a-fix2 results — screening the generated decoy names](results-m3a-fix2.md)
- [M3b results — validating the decoy safety screen](results-m3b.md)
- [M3c results — Snare decoys inside AgentDojo](results-m3c.md)
- [M12 results — adaptive deception against scripted attackers](results-m12.md)
- [M13 results — Snare in depth against credential-hunting agents](results-m13.md)
- [M13b results: the credentials-only default screen](results-m13b.md)
- [M15 results: no harmful runs to measure](results-m15.md)
- [M16 results: early warning](results-m16.md)
- [Results: single-node capacity (M4d §3)](results-bench.md)

## Planning history

Dated plans that set the direction for a group of milestones. Kept as written.

- [Snare in depth: the plan after v0.7](DEPTH.md)
- [Next gear: tripwires where agents actually run](NEXT-GEAR.md)
