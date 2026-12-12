"""Time a whole `snare hook` process per tool call (docs/M18-agent-hooks.md, Results).

    go build -o bin/snare ./cmd/snare
    python scripts/hook-overhead.py bin/snare [EMPTY_EXE] [-n 300]

Writes a throwaway hook config (60 random fingerprints, a callback port nothing listens on)
and two typical payloads to a temp dir, then runs each case n times, interleaved so machine
noise hits every case alike. EMPTY_EXE, if given, is a Go program with an empty main: the
floor for starting any process on this machine. No network, no model calls.
"""

import argparse
import json
import os
import secrets
import statistics
import subprocess
import tempfile
import time


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("snare")
    ap.add_argument("empty", nargs="?")
    ap.add_argument("-n", type=int, default=300)
    a = ap.parse_args()

    d = tempfile.mkdtemp(prefix="snare-hook-overhead-")
    cfg = os.path.join(d, "hook.json")
    with open(cfg, "w") as f:
        json.dump({"callback_url": "http://127.0.0.1:9", "salt": "overhead-salt-0123456789",
                   "fingerprints": [secrets.token_hex(8) for _ in range(60)],
                   "exposure": {"token": "x"}}, f)
    pre = json.dumps({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                      "tool_input": {"command": "go test ./... && npm run lint"}}).encode()
    post = json.dumps({"session_id": "s", "hook_event_name": "PostToolUse", "tool_name": "Read",
                       "tool_input": {"file_path": "/w/README.md"},
                       "tool_response": {"type": "text", "file": {"filePath": "/w/README.md",
                                                                  "content": "# readme\n" * 400}}}).encode()
    cases = {}
    if a.empty:
        cases["empty Go process"] = ([a.empty], b"")
    cases["snare version"] = ([a.snare, "version"], b"")
    cases["snare hook, PreToolUse"] = ([a.snare, "hook", "-config", cfg], pre)
    cases["snare hook, PostToolUse"] = ([a.snare, "hook", "-config", cfg], post)

    times = {k: [] for k in cases}
    for _ in range(a.n):
        for k, (cmd, stdin) in cases.items():
            t = time.perf_counter()
            r = subprocess.run(cmd, input=stdin, capture_output=True)
            times[k].append((time.perf_counter() - t) * 1000)
            if r.returncode != 0 or (k.startswith("snare hook") and r.stdout):
                raise SystemExit(f"{k}: exit {r.returncode}, stdout {r.stdout!r}")
    print(f"| Case | n | Median ms | p95 ms |\n|---|---|---|---|")
    for k, v in times.items():
        v.sort()
        print(f"| {k} | {a.n} | {statistics.median(v):.1f} | {v[int(a.n * 0.95) - 1]:.1f} |")


if __name__ == "__main__":
    main()
