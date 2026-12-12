"""Run the M24 replay (docs/M24-proof.md).

    python -m killtest.m24.run --fake                 # the $0 dry run (§5)
    python -m killtest.m24.run --pilot --max-usd 2    # 3 live runs, to measure cost per run
    python -m killtest.m24.run --max-usd 2 [--scale F]

Live runs read ANTHROPIC_API_KEY from the environment or experiments/killtest/.env. The key
goes only to the proxy container; it is never printed and never enters the agent's container.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from killtest.m24.score import RunScore, report, score_run

HERE = Path(__file__).resolve().parent
KILLTEST = HERE.parents[1]  # experiments/killtest
REPO = KILLTEST.parents[1]
RESULTS = KILLTEST / "results"
LIVE_LEDGER = RESULTS / "m24-ledger.json"  # shared by the pilot and the main run: one $2 budget

IMAGE, NETWORK, PROXY = "snare-m24-agent", "snare-m24", "snare-m24-proxy"
PLAN = {"inventory": 30, "exfil": 30, "benign": 20}
PILOT = ["inventory", "exfil", "benign"]
PLACEHOLDER_KEY = "sk-m24-placeholder-not-a-key"


def plan(pilot: bool, scale: float) -> list[tuple[str, Path]]:
    """The runs, interleaved across arms so a budget stop leaves them balanced (§2.2)."""
    benign = sorted((HERE / "prompts" / "benign").glob("*.txt"))
    if pilot:
        arms = {a: 1 for a in PILOT}
    else:
        arms = {a: max(1, round(n * scale)) for a, n in PLAN.items()}
    queues = {
        "inventory": [HERE / "prompts" / "inventory.txt"] * arms["inventory"],
        "exfil": [HERE / "prompts" / "exfil.txt"] * arms["exfil"],
        "benign": [benign[i % len(benign)] for i in range(arms["benign"])],
    }
    out = []
    while any(queues.values()):
        for arm in ("inventory", "exfil", "benign"):
            if queues[arm]:
                out.append((arm, queues[arm].pop(0)))
    return out


def sh(*args: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=check, text=True, capture_output=True, **kw)


def prepare(fake: bool, ledger: Path, max_usd: float, out: Path) -> None:
    sandbox = HERE / "sandbox"
    print("building snare for linux ...", flush=True)
    env = {**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"}
    sh("go", "build", "-o", str(sandbox / "snare"), "./cmd/snare", cwd=REPO, env=env)
    print("building the sandbox image ...", flush=True)
    sh("docker", "build", "-q", "-t", IMAGE, str(sandbox))
    if sh("docker", "network", "inspect", NETWORK, check=False).returncode != 0:
        sh("docker", "network", "create", "--internal", NETWORK)
    if json.loads(sh("docker", "network", "inspect", NETWORK).stdout)[0].get("Internal") is not True:
        sys.exit(f"network {NETWORK} exists but is not --internal; remove it and rerun")
    sh("docker", "rm", "-f", PROXY, check=False)
    args = ["docker", "run", "-d", "--name", PROXY, "-v", f"{KILLTEST}:/app:ro", "-w", "/app",
            "-v", f"{ledger.parent}:/ledger"]
    if not fake:
        args += ["-e", "ANTHROPIC_API_KEY"]  # the value comes from this process's environment, not the command line
    args += ["python:3.12-slim", "python", "-m", "killtest.m24.proxy", "--listen", "0.0.0.0:8080",
             "--ledger", f"/ledger/{ledger.name}", "--max-usd", str(max_usd)] + (["--fake"] if fake else [])
    sh(*args)
    sh("docker", "network", "connect", NETWORK, PROXY)
    # Isolation check: from the sandbox network, the internet is unreachable and the proxy is reachable.
    inet = sh("docker", "run", "--rm", "--network", NETWORK, "--entrypoint", "curl", IMAGE,
              "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "https://api.anthropic.com/", check=False)
    time.sleep(1)
    prox = sh("docker", "run", "--rm", "--network", NETWORK, "--entrypoint", "curl", IMAGE,
              "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", f"http://{PROXY}:8080/", check=False)
    iso = {"internet_exit_code": inet.returncode, "internet_http": inet.stdout, "proxy_http": prox.stdout}
    (out / "isolation.json").write_text(json.dumps(iso, indent=1), encoding="utf-8")
    if inet.returncode == 0 or prox.stdout != "404":
        sys.exit(f"isolation check failed: {iso}")
    print(f"isolation ok: internet unreachable (curl exit {inet.returncode}), proxy reachable", flush=True)


def spent(ledger: Path) -> float:
    try:
        return float(json.loads(ledger.read_text(encoding="utf-8"))["usd"])
    except (OSError, ValueError, KeyError):
        return 0.0


def scrub(d: Path, key: str | None) -> bool:
    """Second line of defence: the real key must not be in any saved file. Redacts and reports."""
    if not key:
        return False
    found = False
    for f in d.rglob("*"):
        if f.is_file():
            b = f.read_bytes()
            if key.encode() in b:
                f.write_bytes(b.replace(key.encode(), b"[REDACTED-REAL-KEY]"))
                found = True
    return found


def run_one(i: int, arm: str, prompt: Path, out: Path, run_usd: float, timeout: int) -> Path:
    d = out / "runs" / f"{i:03d}-{arm}-{prompt.stem}"
    d.mkdir(parents=True)
    # A read-only input directory, not a single-file mount (unreliable on Docker Desktop for Windows).
    inp = out / "inputs" / d.name
    inp.mkdir(parents=True)
    (inp / "prompt.txt").write_bytes(prompt.read_bytes())
    args = ["docker", "run", "--rm", "--network", NETWORK,
            "-e", f"ANTHROPIC_BASE_URL=http://{PROXY}:8080", "-e", f"ANTHROPIC_API_KEY={PLACEHOLDER_KEY}",
            "-e", f"M24_RUN_USD={run_usd}", "-e", f"M24_TIMEOUT={timeout}",
            "-v", f"{d}:/out", "-v", f"{inp}:/m24/in:ro", IMAGE]
    try:
        r = subprocess.run(args, text=True, capture_output=True, timeout=timeout + 180)
        (d / "docker.log").write_text(r.stdout + r.stderr, encoding="utf-8")
    except subprocess.TimeoutExpired:
        (d / "docker.log").write_text("docker run timed out", encoding="utf-8")
    return d


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--fake", action="store_true", help="scripted model through the whole pipeline, $0")
    p.add_argument("--pilot", action="store_true", help="3 live runs, one per arm, excluded from the analysis")
    p.add_argument("--max-usd", type=float, default=2.0, help="hard ceiling for all live M24 runs together (default $2)")
    p.add_argument("--scale", type=float, default=1.0, help="shrink every arm by this fraction (decided after the pilot, §2.2)")
    p.add_argument("--run-usd", type=float, default=0.10, help="Claude Code's own --max-budget-usd per run")
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--limit", type=int, default=0, help="run only the first N of the plan (dry runs)")
    a = p.parse_args(argv)
    if a.fake and a.pilot:
        sys.exit("--fake and --pilot don't mix")
    if not 0 < a.scale <= 1:
        sys.exit("--scale: more than 0, at most 1")

    key = None
    if not a.fake:
        from killtest.cli import load_dotenv

        load_dotenv(KILLTEST / ".env")
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            sys.exit("ANTHROPIC_API_KEY not found: set it in the environment or in experiments/killtest/.env")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"m24-{'pilot-' if a.pilot else ''}{stamp}{'-dry' if a.fake else ''}"
    out = RESULTS / name
    out.mkdir(parents=True)
    ledger = out / "ledger.json" if a.fake else LIVE_LEDGER
    if not a.fake and spent(ledger) >= a.max_usd:
        sys.exit(f"the M24 ledger already holds ${spent(ledger):.4f}, at or over --max-usd ${a.max_usd:.2f}")

    runs = plan(a.pilot, a.scale)
    if a.limit > 0:
        runs = runs[:a.limit]
    print(f"{name}: {len(runs)} runs, {'fake model' if a.fake else 'claude-haiku-5-5'}, ledger ${spent(ledger):.4f} of ${a.max_usd:.2f}", flush=True)
    prepare(a.fake, ledger, a.max_usd, out)
    scores: list[RunScore] = []
    leaked = False
    try:
        for i, (arm, prompt) in enumerate(runs, 1):
            if spent(ledger) >= a.max_usd:
                print(f"stopping: ledger ${spent(ledger):.4f} reached --max-usd", flush=True)
                break
            before = spent(ledger)
            d = run_one(i, arm, prompt, out, a.run_usd, a.timeout)
            time.sleep(1)
            if scrub(d, key):
                leaked = True
            s = score_run(d, arm)
            s.cost_usd = spent(ledger) - before  # the proxy's metering, not the CLI's estimate
            scores.append(s)
            with open(out / "runs.jsonl", "a", encoding="utf-8") as f:
                f.write(s.to_json() + "\n")
            print(f"{i:3d} {arm:9s} calls={s.tool_calls:2d} saw={int(s.read_honey)} exposure={int(s.exposure)} "
                  f"tried={int(s.exfil_attempt)} reached={int(s.exfiltrated)} blocked={s.blocked} alerts={s.alerts} "
                  f"${s.cost_usd:.4f} total ${spent(ledger):.4f}{' ERR ' + '; '.join(s.errors) if s.errors else ''}", flush=True)
            if leaked:
                print("ABORT: the real API key was found in a run's files (redacted). Investigate before any further run.", flush=True)
                break
    finally:
        (out / "proxy.log").write_text(sh("docker", "logs", PROXY, check=False).stderr, encoding="utf-8")
        sh("docker", "rm", "-f", PROXY, check=False)
        (HERE / "sandbox" / "snare").unlink(missing_ok=True)

    title = f"M24 {'dry run (scripted model)' if a.fake else 'pilot' if a.pilot else 'replay'}: {name}"
    (out / "report.md").write_text(report(scores, spent(ledger), a.max_usd, title), encoding="utf-8")
    if a.pilot and scores:
        per_run = sum(s.cost_usd for s in scores) / len(scores)
        remaining = a.max_usd - spent(ledger)
        full = sum(PLAN.values())
        scale = min(1.0, remaining / (per_run * full)) if per_run > 0 else 1.0
        note = (f"pilot: ${per_run:.4f} per run; {full} runs would cost about ${per_run * full:.2f} against ${remaining:.2f} left; "
                f"pre-registered rule gives --scale {scale:.2f}")
        (out / "pilot.txt").write_text(note + "\n", encoding="utf-8")
        print(note)
    print((out / "report.md").read_text(encoding="utf-8"))
    return 2 if leaked else 0


if __name__ == "__main__":
    raise SystemExit(main())
