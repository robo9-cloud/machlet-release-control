#!/usr/bin/env python3
"""Assemble exact gate records into the one promotion evidence statement."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import shutil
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
    "assemble_evidence_publisher", ROOT / "scripts" / "release" / "publish-distribution.py"
)
EVIDENCE = load_module(
    "assemble_evidence_validator", ROOT / "scripts" / "release" / "promotion-evidence.py"
)


class AssemblyError(ValueError):
    """Gate records cannot form one complete promotion statement."""


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def parse_time(value: str, description: str) -> dt.datetime:
    try:
        parsed = dt.datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as error:
        raise AssemblyError(f"{description} is invalid") from error
    if not value.endswith("Z") or parsed.tzinfo != dt.timezone.utc or parsed.microsecond:
        raise AssemblyError(f"{description} must use whole UTC seconds")
    return parsed


def assemble(
    publication_directory: Path,
    gates_directory: Path,
    output: Path,
    generated_at: str,
    expires_at: str,
) -> None:
    publication = PUBLISHER.load_publication(publication_directory)
    generated = parse_time(generated_at, "generated_at")
    expires = parse_time(expires_at, "expires_at")
    if expires <= generated or expires - generated > EVIDENCE.MAXIMUM_EVIDENCE_AGE:
        raise AssemblyError("promotion evidence validity window is outside policy")
    if output.exists():
        raise AssemblyError("promotion evidence output already exists")
    expected = {f"gate-{name}.json" for name in EVIDENCE.REQUIRED_GATES}
    try:
        found = {path.name for path in gates_directory.iterdir()}
    except OSError as error:
        raise AssemblyError("promotion gate directory is unavailable") from error
    if found != expected:
        raise AssemblyError("promotion gate file set is incomplete")
    subjects = EVIDENCE.publication_subjects(publication)
    references = []
    output.mkdir(parents=True)
    try:
        for name in sorted(EVIDENCE.REQUIRED_GATES):
            source = gates_directory / f"gate-{name}.json"
            gate, content = EVIDENCE.read_canonical_json(source, f"promotion gate {name}")
            EVIDENCE.validate_gate(gate, name, publication, generated, subjects)
            destination = output / source.name
            shutil.copyfile(source, destination)
            references.append(
                {
                    "file": source.name,
                    "name": name,
                    "sha256": digest(content),
                    "size": len(content),
                }
            )
        manifest = {
            "binary_terms": {
                "url": publication.terms_url,
                "version": publication.terms_version,
            },
            "expires_at": expires_at,
            "gates": references,
            "generated_at": generated_at,
            "product": "machlet",
            "release": {
                "commit": publication.commit,
                "id": publication.version,
                "publication_manifest_sha256": publication.manifest_sha256,
            },
            "schema_version": 1,
            "signature": {
                "bundle": "promotion-evidence.json.sigstore.json",
                "identity": EVIDENCE.PROMOTION_IDENTITY,
                "issuer": EVIDENCE.SIGSTORE_ISSUER,
                "scheme": "sigstore-keyless-v1",
            },
        }
        (output / "promotion-evidence.json").write_bytes(canonical_json(manifest))
    except Exception:
        shutil.rmtree(output, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-directory", required=True, type=Path)
    parser.add_argument("--gates-directory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--generated-at", required=True)
    parser.add_argument("--expires-at", required=True)
    args = parser.parse_args()
    try:
        assemble(
            args.publication_directory,
            args.gates_directory,
            args.output,
            args.generated_at,
            args.expires_at,
        )
    except (
        AssemblyError,
        PUBLISHER.PublicationError,
        EVIDENCE.EvidenceError,
        OSError,
    ) as error:
        print(f"promotion evidence assembly: {error}", file=sys.stderr)
        return 1
    print(f"promotion evidence assembled: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
