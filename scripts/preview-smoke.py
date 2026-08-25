#!/usr/bin/env python3
"""Record anonymous retrieval and full-byte verification of a final candidate."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PUBLISHER = load_module(
    "preview_smoke_publisher", ROOT / "scripts" / "release" / "publish-distribution.py"
)
EVIDENCE = load_module(
    "preview_smoke_evidence", ROOT / "scripts" / "release" / "promotion-evidence.py"
)
GATES = load_module("preview_smoke_gates", ROOT / "scripts" / "release-gate.py")


class PreviewError(ValueError):
    """Anonymous final-candidate verification did not pass."""


def verify(
    publication_directory: Path,
    output: Path,
    version: str,
    commit: str,
    run_url: str,
) -> None:
    publication = PUBLISHER.load_publication(publication_directory)
    if publication.version != version or publication.commit != commit:
        raise PreviewError("publication identity does not match the request")
    by_name = {artifact.name: artifact.path for artifact in publication.artifacts}
    required = {"release-manifest.json", "update-manifest.json"}
    for operating_system in ("linux", "darwin", "windows"):
        for architecture in ("amd64", "arm64"):
            required.add(
                EVIDENCE.expected_archive_name(
                    version, f"{operating_system}_{architecture}"
                )
            )
    if not required.issubset(by_name):
        raise PreviewError("publication is missing a preview-smoke subject")
    if output.exists():
        raise PreviewError("preview-smoke output already exists")
    output.mkdir(parents=True)
    gate = GATES.build(
        "preview-anonymous-downloads",
        version,
        commit,
        run_url,
        [by_name[name] for name in sorted(required)],
    )
    (output / "gate-preview-anonymous-downloads.json").write_bytes(
        GATES.canonical_json(gate)
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-directory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-url", required=True)
    args = parser.parse_args()
    try:
        verify(
            args.publication_directory,
            args.output,
            args.release_id,
            args.commit,
            args.run_url,
        )
    except (PreviewError, PUBLISHER.PublicationError, GATES.GateError, OSError) as error:
        print(f"preview smoke: {error}", file=sys.stderr)
        return 1
    print(f"preview anonymous verification passed: {args.release_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
