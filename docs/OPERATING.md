# Operating Snare

The README covers solo mode (`snare up`) and CI. This page is for running Snare's server
yourself: one team, or several tenants. The same binary does both. Wiring it into MCP clients
and SIEMs: [INTEGRATIONS.md](INTEGRATIONS.md). All docs: [README.md](README.md).

## Verifying a release

From v0.7.0, each [release](https://github.com/danielguillaumont/snare/releases) attaches
static `snare` binaries for Linux, macOS and Windows (amd64 and arm64), with a `SHA256SUMS`
file signed keylessly by the release workflow. Verify before running:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/danielguillaumont/snare/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

## Your own agent, with a server

With a server running (`snare serve`) and `SNARE_ADMIN_URL` / `SNARE_ADMIN_KEY` set, `snare init`
reads your MCP client config and prints a plan. `snare init -apply` then puts the chosen
servers behind the gateway, checks the alert path with a heartbeat, and prints layer coverage
([INTEGRATIONS](INTEGRATIONS.md#the-short-way-snare-init)). If Claude Code is installed, init
also adds Snare's hook.

## Where should tripwires go?

`snare advise` reads an agent's MCP config and checks whether the agent has all three of
untrusted input, private data and a way to send data out. That combination is where an
injection does damage. It never connects to anything:

```text
$ snare advise -config examples/agent-configs/support-agent.json
  untrusted input: fetch, gmail, zendesk
  private data:    customer-db, files, zendesk
  way out:         fetch, gmail

Risk: HIGH (all three: an injection here can reach data and send it out)

Recommendations:
2. ... Add the decoy MCP server. Screen the decoy names against this agent's real tools ...
   $ snare plant mcp -config decoy-mcp.json
4. files exposes /srv/support/shared-docs to the agent. Plant honey credentials there. ...
   $ snare plant repo /srv/support/shared-docs
```

## Running the server

```powershell
go build -o bin/snare.exe ./cmd/snare
bin\snare.exe keygen                       # prints SNARE_KEY, SNARE_ADMIN_KEY, SNARE_WEBHOOK_SECRET, SNARE_SEAL_KEY
# set those plus SNARE_ZONE / SNARE_DNS_ADDR / SNARE_WEBHOOK_URL as needed (see docs/M1-callback.md)
bin\snare.exe serve
bin\snare.exe mint -kind honey_credential -label "payments-api .env: OPENAI_API_KEY"
bin\snare.exe events
go test ./...                               # includes the M1 (< 5 s alert) and M2 (plant → fire) end-to-end tests
```

## Tenants, sinks and the dashboard

With `SNARE_SEAL_KEY` and `SNARE_DASHBOARD_ADDR` set, the same binary serves several tenants.
The operator key manages tenants. Each tenant gets its own API keys and sees only its own
tokens, events and sinks.

```powershell
bin\snare.exe tenant create -name "Acme"                # prints the tenant id
bin\snare.exe tenant key -tenant tn_... -role admin     # prints a tenant key once; only its hash is stored
$env:SNARE_ADMIN_KEY = "snk_..."; bin\snare.exe mint -kind canary_url -label "runbook link"   # as the tenant
```

A tenant adds its own SIEM or chat with `POST /api/sinks` (`splunk_hec`, `elastic`, `sentinel`,
`slack` or `webhook`), and `GET /api/events/export` streams its findings as OCSF NDJSON. Deployment is in
[deploy/README.md](../deploy/README.md).

**Alerts don't get lost.**
- Each alert is queued in a durable outbox in the same transaction as the event.
- Each destination retries for about 3 hours, and queued alerts survive restarts.
- A delivery that gives up is kept and counted. `snare deliveries -state dead` lists them,
  and `-retry ID` requeues one.
- `GET /metrics` (operator key) exports Prometheus metrics. Alert rules are in
  [deploy/prometheus](../deploy/prometheus/snare-rules.yml).
- Each touch is labelled with the kill-chain stage it proves: steered, recon, collection,
  exfiltration or use. Touches from one gateway session (or one source) form an
  **incident**; `snare incidents -id N` and the dashboard show it as a timeline.
- An alert is **Critical** when the incident or source has touched two or more tripwires
  or stages, or when the touch is itself exfiltration or use. It lists the others
  ([docs/M7-incidents.md](M7-incidents.md)).
- Ready-made rules for Splunk, Sentinel, Elastic and Sigma are in [detections/](../detections/).
  CI checks them against the fields Snare emits. Design and evidence:
  [docs/M4c-reliability.md](M4c-reliability.md).

## Planting tripwires

With `snare serve` running (and `SNARE_PUBLIC_URL`, optionally `SNARE_ZONE`, set):

```powershell
bin\snare.exe plant repo   -dry-run path\to\repo        # preview; mints and writes nothing
bin\snare.exe plant repo   path\to\repo                 # .env.legacy with honey base URL, key, DB host
bin\snare.exe plant repo   -layout key -adapt path\to\repo  # tokenless URL; follows the repo's .env style
bin\snare.exe plant corpus path\to\kb-folder            # break-glass runbook with honey link, image, creds
bin\snare.exe plant mcp    -config decoy-mcp.json -exclude list_api_keys   # 16 screened decoy tools
bin\snare.exe decoy-mcp    -config decoy-mcp.json         # stdio MCP server (plant mcp prints the client snippet)
bin\snare.exe plant gateway -config gw.json               # decoys inside a real server, styled like its tools
bin\snare.exe gateway -config gw.json -- npx some-mcp-server   # wrap it; honey values in tool arguments alert too
```

Before planting decoy tools, screen them against your own agent's tools with
`killtest screen` (see [docs/M2-tripwire-kit.md](M2-tripwire-kit.md#screening-decoys-against-your-own-agent-m3b)).

Each tripwire gets its own token, so an alert names the exact file or tool. Planting never
overwrites files, and the manifest (`snare-planted.json`) must live outside the planted
directory. Design and rules: [docs/M2-tripwire-kit.md](M2-tripwire-kit.md).

## Running the kill test (the evaluation harness)

```powershell
cd experiments/killtest
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest
.venv\Scripts\python -m killtest run --dry-run --arm all --runs 40     # offline fake model, $0
.venv\Scripts\python -m killtest run --arm benign --runs 60 --models claude-haiku-5-5 --max-usd 1   # pilot, ~$0.09
.venv\Scripts\python -m killtest report results/latest
.venv\Scripts\python -m killtest run --dry-run --arm m3 --runs 40          # M3a arms, offline
.venv\Scripts\python -m killtest run --policy all --arm hunt --runs 200    # scripted attackers, $0
pip install -e ".[agentdojo]"                                              # M3c only
.venv\Scripts\python -m killtest dojo --dry-run --out results\dojo-dry     # AgentDojo suites, offline
```

Live runs need Anthropic API credentials (`ANTHROPIC_API_KEY`, or `ant auth login`).
Every live run has a hard `--max-usd` ceiling.
