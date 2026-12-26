"""Check Kotidam's own control matrices: ``python -m kotidam.controls``.

Exits with status 1 if the pinned standards fail their integrity check or a
matrix is inconsistent with its standard.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from kotidam.controls.matrix import MatrixError, load_matrix, summarise, validate_matrix
from kotidam.standards import ManifestError, load_aisvs, load_asvs, verify_manifest

MATRICES = {"asvs": "asvs-5.0.0.yaml", "aisvs": "aisvs-1.01.yaml"}


def main(argv: list[str] | None = None) -> int:
    """Verify the standards, validate each matrix and print a summary as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--standards", type=Path, default=Path("standards"))
    parser.add_argument("--controls", type=Path, default=Path("security/controls"))
    args = parser.parse_args(argv)
    try:
        verify_manifest(args.standards)
    except ManifestError as exc:
        print(f"standards integrity check failed: {exc}", file=sys.stderr)
        return 1
    catalogues = {"asvs": load_asvs(args.standards), "aisvs": load_aisvs(args.standards)}
    failed = False
    summaries = []
    for standard, filename in MATRICES.items():
        try:
            matrix = load_matrix(args.controls / filename)
            validate_matrix(matrix, catalogues[standard])
        except (MatrixError, OSError) as exc:
            failed = True
            problems = exc.problems if isinstance(exc, MatrixError) else [str(exc)]
            for problem in problems:
                print(f"{filename}: {problem}", file=sys.stderr)
            continue
        summaries.append(summarise(matrix, catalogues[standard]))
    print(json.dumps(summaries, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
