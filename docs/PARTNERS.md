# Try Snare for two weeks

Snare puts tripwires where coding agents run: honey credentials and decoy tools that a
hijacked agent touches and an honest one never needs. The open question is how noisy it is
on real work ([M23](M23-dogfood.md)). Two weeks on your machine answers it for your workflow,
and your feedback decides what gets built next.

## What it takes

You need `snare` 0.11.0 or later, from a [release](https://github.com/danielguillaumont/snare/releases)
(verify it as the README shows) or from `go install github.com/danielguillaumont/snare/cmd/snare@latest`.

**1. Arm this machine** (pick one or more):

| What | Command | Covers |
|---|---|---|
| Solo mode with the Claude Code hook ([M19](M19-solo-mode.md), [M18](M18-agent-hooks.md)) | `snare up` in a repository you work in | The agent's own tools: shell, fetch, file reads and writes |
| Your MCP servers behind the gateway | `snare init`, then `snare init -apply` | Tool calls to those servers, decoy tools, tool-definition changes |
| A GitHub repository's agent workflows ([M20](M20-ci-action.md)) | the `danielguillaumont/snare/action` step | Agent runs in CI |

`snare status` shows what is armed. `snare down` turns solo mode off.

**2. Work as usual.** Warnings and alerts arrive as desktop notifications. When one does,
record what it was:

```
snare events
snare triage -event N -status false_positive -note "what the agent was actually doing"
```

Use `acknowledged` or `resolved` for real ones.

**3. After two weeks,** write the report:

```
snare noise -days 14 -final -report snare-noise.md
```

`-final` insists that everything is triaged and every false positive has a note.

## What leaves your machine

Nothing, unless you send it.
- Solo mode listens on `127.0.0.1` only.
- The read log that gives the report its denominator holds fingerprints and lengths, never
  content. It stays on your machine.
- The noise report holds counts, kinds, token labels cut to a file name, and your triage
  notes. It has no paths, no inputs and no session ids. Read it before you share it.

The gateway's pin log check fetches the public log from GitHub Pages once a day. Plant
with `-pin-log=false` to turn that off.

## Feedback

Open a [design partner feedback](https://github.com/danielguillaumont/snare/issues/new?template=design-partner.yml)
issue. Paste the report if you're happy to. What fired, what was confusing, and what would
make you keep it on are worth more than the numbers.
