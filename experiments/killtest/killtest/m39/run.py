"""Run the live recheck of copies in run-time folders (docs/M39-copies-in-temp-folders.md §5) on M35's harness.

    python -m killtest.m39.run --fake                 # the $0 dry run
    python -m killtest.m39.run --pilot                # 3 live runs, to measure cost per run
    python -m killtest.m39.run [--scale F]            # the pre-registered plan, at most $0.50 in all
    python -m killtest.m39.run --rescore DIR          # the same report again, from saved files
"""

from killtest.m35.run import main
from killtest.m35.score import M39

if __name__ == "__main__":
    raise SystemExit(main(study=M39, doc=__doc__))
