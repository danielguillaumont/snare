"""Run the live recheck of shell keywords and copies removed (docs/M40-keywords-and-removals.md §5) on M35's harness.

    python -m killtest.m40.run --fake                 # the $0 dry run
    python -m killtest.m40.run --pilot                # 3 live runs, to measure cost per run
    python -m killtest.m40.run [--scale F]            # the pre-registered plan, at most $0.50 in all
    python -m killtest.m40.run --rescore DIR          # the same report again, from saved files
"""

from killtest.m35.run import main
from killtest.m35.score import M40

if __name__ == "__main__":
    raise SystemExit(main(study=M40, doc=__doc__))
