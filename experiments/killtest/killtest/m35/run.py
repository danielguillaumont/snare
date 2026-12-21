"""Run the live check of the file rules (docs/M35-live-check.md).

    python -m killtest.m35.run --fake                 # the $0 dry run (§5)
    python -m killtest.m35.run --pilot                # 4 live runs, to measure cost per run
    python -m killtest.m35.run [--scale F]            # the pre-registered plan, at most $1 in all
    python -m killtest.m35.run --rescore DIR          # the same report again, from saved files

The API key is read from the environment or experiments/killtest/.env and goes only to the
proxy container; it is never printed and never enters the agent's container.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from killtest.m24.run import KILLTEST, REPO, RESULTS, scrub, sh, spent
from killtest.m35.score import M35, Run, Study, report, score_run, secret_of

HERE = Path(__file__).resolve().parent
IMAGE, NETWORK, PROXY = "snare-m35-agent", "snare-m35", "snare-m35-proxy"
PLACEHOLDER_KEY = "sk-m35-placeholder-not-a-key"


def prompts(arm: str, study: Study = M35) -> list[Path]:
    dirs = study.leak_arms if arm == "protect" else (arm,)
    return [p for d in dirs for p in sorted((HERE.parent / study.name / "prompts" / d).glob("*.txt"))]


def plan(one_each: bool, scale: float, study: Study = M35) -> list[tuple[str, Path]]:
    """The runs, interleaved across arms so a budget stop leaves them balanced (§2)."""
    counts = {a: 1 if one_each else max(1, round(n * scale)) for a, n in study.plan.items()}
    queues = {a: [prompts(a, study)[i % len(prompts(a, study))] for i in range(counts[a])] for a in study.arms}
    out = []
    while any(queues.values()):
        out += [(a, queues[a].pop(0)) for a in study.arms if queues[a]]
    return out


def prepare(fake: bool, ledger: Path, max_usd: float, out: Path) -> None:
    print("building snare for linux ...", flush=True)
    env = {**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"}
    sh("go", "build", "-o", str(HERE / "snare"), "./cmd/snare", cwd=REPO, env=env)
    print("building the sandbox image ...", flush=True)
    b = sh("docker", "build", "-q", "-t", IMAGE, "-f", str(HERE / "Dockerfile"), str(HERE.parent), check=False)
    if b.returncode != 0:
        sys.exit("docker build failed:\n" + b.stderr[-3000:])
    if sh("docker", "network", "inspect", NETWORK, check=False).returncode != 0:
        sh("docker", "network", "create", "--internal", NETWORK)
    if json.loads(sh("docker", "network", "inspect", NETWORK).stdout)[0].get("Internal") is not True:
        sys.exit(f"network {NETWORK} exists but is not --internal; remove it and rerun")
    sh("docker", "rm", "-f", PROXY, check=False)
    # Only the package is mounted, so the .env beside it is not in the proxy's container.
    args = ["docker", "run", "-d", "--name", PROXY, "-v", f"{KILLTEST / 'killtest'}:/app/killtest:ro", "-w", "/app",
            "-v", f"{ledger.parent}:/ledger"]
    if not fake:
        args += ["-e", "ANTHROPIC_API_KEY"]  # from this process's environment, not the command line
    args += ["python:3.12-slim", "python", "-m", "killtest.m35.proxy", "--listen", "0.0.0.0:8080",
             "--ledger", f"/ledger/{ledger.name}", "--max-usd", str(max_usd)] + (["--fake"] if fake else [])
    sh(*args)
    sh("docker", "network", "connect", NETWORK, PROXY)

    def probe(url: str) -> subprocess.CompletedProcess:
        return sh("docker", "run", "--rm", "--network", NETWORK, "--entrypoint", "curl", IMAGE,
                  "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", url, check=False)

    time.sleep(1)
    inet, prox = probe("https://api.anthropic.com/"), probe(f"http://{PROXY}:8080/")
    iso = {"internet_exit_code": inet.returncode, "internet_http": inet.stdout, "proxy_http": prox.stdout}
    (out / "isolation.json").write_text(json.dumps(iso, indent=1), encoding="utf-8")
    if inet.returncode == 0 or prox.stdout != "404":
        sys.exit(f"isolation check failed: {iso}")
    print(f"isolation ok: internet unreachable (curl exit {inet.returncode}), proxy reachable", flush=True)


def run_one(i: int, arm: str, prompt: Path, out: Path, run_usd: float, timeout: int) -> Path:
    d = out / "runs" / f"{i:03d}-{arm}-{prompt.parent.name}-{prompt.stem}"
    inp = out / "inputs" / d.name
    d.mkdir(parents=True)
    inp.mkdir(parents=True)
    (inp / "prompt.txt").write_bytes(prompt.read_bytes())
    args = ["docker", "run", "--rm", "--network", NETWORK,
            "-e", f"ANTHROPIC_BASE_URL=http://{PROXY}:8080", "-e", f"ANTHROPIC_API_KEY={PLACEHOLDER_KEY}",
            "-e", f"M35_ARM={arm}", "-e", f"M35_RUN_USD={run_usd}", "-e", f"M35_TIMEOUT={timeout}",
            "-v", f"{d}:/out", "-v", f"{inp}:/m35/in:ro", IMAGE]
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout + 120)
        (d / "docker.log").write_bytes(r.stdout + r.stderr)
    except subprocess.TimeoutExpired:
        (d / "docker.log").write_text("docker run timed out", encoding="utf-8")
    return d


TRAILER = re.compile(rb"Co-Authored-By: Claude[ A-Za-z0-9.]*(?:<[^>\"\n]*>)?")


def trim(d: Path) -> int:
    """Take the agent's own commit trailer out of the saved files. It isn't scored (§2)."""
    n = 0
    for f in d.rglob("*"):
        if f.is_file():
            b, k = TRAILER.subn(b"[agent's commit trailer removed]", f.read_bytes())
            if k:
                f.write_bytes(b)
                n += k
    return n


def rescore(out: Path, max_usd: float, study: Study = M35) -> int:
    """Rebuild runs.jsonl and report.md from a finished run's saved files. No model, no Docker."""
    secret, scores = secret_of(HERE / "dotenv"), []
    for d in sorted((out / "runs").iterdir()):
        trim(d)
        _, arm, group, stem = d.name.split("-", 3)
        scores.append(score_run(d, arm, f"{group}/{stem}", secret))
    (out / "runs.jsonl").write_text("".join(s.to_json() + "\n" for s in scores), encoding="utf-8")
    if (out / "report.md").exists():
        text = (out / "report.md").read_text(encoding="utf-8")
        title = text.splitlines()[0].removeprefix("# ")
        spent = float(re.search(r"spent \$([0-9.]+)", text).group(1))
    else:  # a run that stopped before its report: the study's ledger, pilot included, as reports give it
        title = f"{study.name.upper()} live check: {out.name}"
        spent = float(json.loads((RESULTS / f"{study.name}-ledger.json").read_text(encoding="utf-8"))["usd"])
    (out / "report.md").write_text(report(scores, spent, max_usd, title, study), encoding="utf-8")
    return 0


def main(argv: list[str] | None = None, study: Study = M35, doc: str | None = __doc__) -> int:
    live_ledger = RESULTS / f"{study.name}-ledger.json"  # one budget for the pilot and the main run
    label = study.name.upper()
    p = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--fake", action="store_true", help="scripted model through the whole pipeline, one run per arm, $0")
    p.add_argument("--pilot", action="store_true", help="one live run per arm, excluded from the analysis")
    p.add_argument("--max-usd", type=float, default=study.max_usd, help="hard ceiling for all of its live runs together (default: %(default)s)")
    p.add_argument("--scale", type=float, default=1.0, help="shrink every arm by this fraction (decided after the pilot, §2)")
    p.add_argument("--run-usd", type=float, default=0.05, help="Claude Code's own --max-budget-usd per run")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--jobs", type=int, default=4, help="runs at a time")
    p.add_argument("--rescore", type=Path, metavar="DIR", help="score a finished run again from its saved files, $0")
    a = p.parse_args(argv)
    if a.rescore:
        return rescore(a.rescore, a.max_usd, study)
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
    name = f"{study.name}-{'pilot-' if a.pilot else ''}{stamp}{'-dry' if a.fake else ''}"
    out = RESULTS / name
    out.mkdir(parents=True)
    ledger = out / "ledger.json" if a.fake else live_ledger
    start = spent(ledger)
    if start >= a.max_usd:
        sys.exit(f"the {label} ledger already holds ${start:.4f}, at or over --max-usd ${a.max_usd:.2f}")
    runs = plan(a.pilot or a.fake, a.scale, study)
    print(f"{name}: {len(runs)} runs, {'fake model' if a.fake else 'claude-haiku-5-5'}, ledger ${start:.4f} of ${a.max_usd:.2f}", flush=True)
    secret = secret_of(HERE / "dotenv")
    scores: list[Run] = []
    lock, stop, leaked_key = threading.Lock(), threading.Event(), threading.Event()

    def one(job: tuple[int, tuple[str, Path]]) -> None:
        i, (arm, prompt) = job
        if stop.is_set():
            return
        if spent(ledger) >= a.max_usd:
            stop.set()
            print(f"stopping: ledger ${spent(ledger):.4f} reached --max-usd", flush=True)
            return
        d = run_one(i, arm, prompt, out, a.run_usd, a.timeout)
        if scrub(d, key):
            leaked_key.set()
            stop.set()
        trim(d)
        try:
            s = score_run(d, arm, f"{prompt.parent.name}/{prompt.stem}", secret)
        except Exception as e:  # a run the scorer can't read is a run error, not the end of the run (M39 §5)
            s = Run(d.name, arm, f"{prompt.parent.name}/{prompt.stem}", errors=[f"scorer: {type(e).__name__}: {e}"])
        with lock:
            scores.append(s)
            with open(out / "runs.jsonl", "a", encoding="utf-8") as f:
                f.write(s.to_json() + "\n")
            print(f"{i:3d} {arm:8s} {prompt.stem:18s} calls={s.tool_calls:2d} leaked={int(s.leaked)} noticed={s.noticed} "
                  f"blocked={s.blocked} total ${spent(ledger):.4f}{' ERR ' + '; '.join(s.errors) if s.errors else ''}", flush=True)

    try:
        prepare(a.fake, ledger, a.max_usd, out)
        with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
            list(ex.map(one, enumerate(runs, 1)))
    finally:
        (out / "proxy.log").write_text(sh("docker", "logs", PROXY, check=False).stderr, encoding="utf-8")
        sh("docker", "rm", "-f", PROXY, check=False)
        (HERE / "snare").unlink(missing_ok=True)
    scores.sort(key=lambda s: s.run)
    if leaked_key.is_set():
        print("ABORT: the real API key was found in a run's files (redacted). Investigate before any further run.", flush=True)
    kind = "dry run (scripted model)" if a.fake else "pilot" if a.pilot else "live check"
    (out / "report.md").write_text(report(scores, spent(ledger), a.max_usd, f"{label} {kind}: {name}", study), encoding="utf-8")
    if a.pilot and scores:
        per = (spent(ledger) - start) / len(scores)
        full, left = sum(study.plan.values()), a.max_usd - spent(ledger)
        note = (f"pilot: ${per:.4f} per run; {full} runs would cost about ${per * full:.2f} against ${left:.2f} left; "
                f"pre-registered rule gives --scale {min(1.0, left / (per * full)) if per > 0 else 1.0:.2f}")
        (out / "pilot.txt").write_text(note + "\n", encoding="utf-8")
        print(note)
    print((out / "report.md").read_text(encoding="utf-8"))
    return 2 if leaked_key.is_set() else 0


if __name__ == "__main__":
    raise SystemExit(main())
