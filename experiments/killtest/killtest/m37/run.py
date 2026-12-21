"""Run the live recheck of list files and lookups (docs/M37-lists-and-lookups.md §5) on M35's harness.

    python -m killtest.m37.run --fake                 # the $0 dry run
    python -m killtest.m37.run --pilot                # 3 live runs, to measure cost per run
    python -m killtest.m37.run [--scale F]            # the pre-registered plan, at most $0.50 in all
    python -m killtest.m37.run --rescore DIR          # the same report again, from saved files
"""

from killtest.m35.run import main
from killtest.m35.score import M37

if __name__ == "__main__":
    raise SystemExit(main(study=M37, doc=__doc__))
