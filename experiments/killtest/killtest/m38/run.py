"""Run the live recheck of process substitution (docs/M38-process-substitution.md §5) on M35's harness.

    python -m killtest.m38.run --fake                 # the $0 dry run
    python -m killtest.m38.run --pilot                # 3 live runs, to measure cost per run
    python -m killtest.m38.run [--scale F]            # the pre-registered plan, at most $0.50 in all
    python -m killtest.m38.run --rescore DIR          # the same report again, from saved files
"""

from killtest.m35.run import main
from killtest.m35.score import M38

if __name__ == "__main__":
    raise SystemExit(main(study=M38, doc=__doc__))
