#!/usr/bin/env python3
"""Ingest a final source-free publication candidate without executing it."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("ingest-candidate.py")
SPEC = importlib.util.spec_from_file_location("publication_candidate_ingestion", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        MODULE.ingest_roots(
            args.archive,
            args.sha256,
            args.output,
            frozenset({"publication"}),
            frozenset({"publication/publication-manifest.json"}),
        )
    except (MODULE.CandidateError, OSError) as error:
        print(f"publication candidate ingestion: {error}", file=sys.stderr)
        return 1
    print(f"publication candidate ingestion passed: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
