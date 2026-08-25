#!/usr/bin/env python3
"""Combine final subjects and verified bundles into a promotable publication."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


POLICY = load_module("assemble_publication_policy", ROOT / "scripts" / "sign-provenance.py")
PUBLISHER = load_module(
    "assemble_publication_publisher", ROOT / "scripts" / "release" / "publish-distribution.py"
)


class AssemblyError(ValueError):
    """Signed result cannot be bound to the publication input."""


def read_json(path: Path, description: str) -> Mapping[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AssemblyError(f"{description} is invalid") from error
    if not isinstance(document, dict):
        raise AssemblyError(f"{description} must be an object")
    return document


def media_type(name: str) -> str:
    if name.endswith(".tar.gz"):
        return "application/gzip"
    if name.endswith(".zip"):
        return "application/zip"
    if name.endswith(".json"):
        return "application/json"
    return "text/plain; charset=utf-8"


def assemble(publication_input: Path, signed: Path, output: Path) -> None:
    if output.exists():
        raise AssemblyError("publication output already exists")
    update = read_json(publication_input / "update-manifest.json", "update manifest")
    release = update.get("release")
    if not isinstance(release, dict):
        raise AssemblyError("update manifest release is invalid")
    version, commit, published_at = release.get("id"), release.get("commit"), release.get("published_at")
    if not isinstance(version, str) or not isinstance(commit, str) or not isinstance(published_at, str):
        raise AssemblyError("update manifest release identity is invalid")
    expected_subjects = POLICY.expected_subjects(version, final=True)
    expected_signed = set(expected_subjects)
    expected_signed.update(f"{name}.sigstore.json" for name in expected_subjects)
    expected_signed.update({"provenance-evidence.json", "gate-sigstore-provenance.json"})
    try:
        signed_names = {path.name for path in signed.iterdir()}
    except OSError as error:
        raise AssemblyError("signed result directory is unavailable") from error
    if signed_names != expected_signed:
        raise AssemblyError("signed result file allowlist changed")
    for name in expected_subjects:
        source = publication_input / name
        result = signed / name
        if (
            not source.is_file()
            or source.is_symlink()
            or not result.is_file()
            or result.is_symlink()
            or source.stat().st_size != result.stat().st_size
            or POLICY.file_sha256(source) != POLICY.file_sha256(result)
        ):
            raise AssemblyError(f"signed subject {name!r} conflicts with publication input")

    provenance = read_json(signed / "provenance-evidence.json", "provenance evidence")
    if (
        provenance.get("schema_version") != 1
        or provenance.get("product") != "machlet"
        or provenance.get("release") != {"commit": commit, "id": version}
        or provenance.get("runner_environment") != "github-hosted"
        or provenance.get("workflow_identity") != POLICY.IDENTITY
        or provenance.get("issuer") != POLICY.ISSUER
        or not isinstance(provenance.get("signatures"), list)
        or len(provenance["signatures"]) != len(expected_subjects)
    ):
        raise AssemblyError("provenance evidence identity or subject set is invalid")
    evidence_subjects: set[str] = set()
    for record in provenance["signatures"]:
        if not isinstance(record, dict) or set(record) != {"bundle", "subject"}:
            raise AssemblyError("provenance evidence record is invalid")
        subject = record.get("subject")
        bundle = record.get("bundle")
        if not isinstance(subject, dict) or not isinstance(bundle, dict):
            raise AssemblyError("provenance evidence metadata is invalid")
        name = subject.get("name")
        if name not in expected_subjects or name in evidence_subjects:
            raise AssemblyError("provenance evidence subject is unexpected or duplicated")
        subject_path = signed / str(name)
        bundle_path = signed / f"{name}.sigstore.json"
        if (
            subject.get("sha256") != POLICY.file_sha256(subject_path)
            or subject.get("size") != subject_path.stat().st_size
            or bundle.get("name") != bundle_path.name
            or bundle.get("sha256") != POLICY.file_sha256(bundle_path)
            or bundle.get("size") != bundle_path.stat().st_size
        ):
            raise AssemblyError("provenance evidence digest conflicts")
        evidence_subjects.add(str(name))
    if evidence_subjects != set(expected_subjects):
        raise AssemblyError("provenance evidence coverage is incomplete")

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="publication-", dir=output.parent.resolve()))
    publication = temporary / "publication"
    gates = temporary / "evidence"
    publication.mkdir()
    gates.mkdir()
    try:
        for source in publication_input.iterdir():
            if not source.is_file() or source.is_symlink():
                raise AssemblyError("publication input contains a non-regular file")
            shutil.copyfile(source, publication / source.name)
        for name in sorted(expected_subjects):
            shutil.copyfile(signed / f"{name}.sigstore.json", publication / f"{name}.sigstore.json")
        shutil.copyfile(signed / "provenance-evidence.json", publication / "provenance-evidence.json")
        shutil.copyfile(
            signed / "gate-sigstore-provenance.json",
            gates / "gate-sigstore-provenance.json",
        )

        artifacts = []
        for path in sorted(publication.iterdir(), key=lambda item: item.name):
            artifacts.append(
                {
                    "media_type": media_type(path.name),
                    "name": path.name,
                    "sha256": POLICY.file_sha256(path),
                    "size": path.stat().st_size,
                }
            )
        terms = update.get("binary_terms")
        if not isinstance(terms, dict):
            raise AssemblyError("update manifest binary terms are invalid")
        release_manifest = publication / "release-manifest.json"
        publication_manifest = {
            "artifacts": artifacts,
            "binary_terms": terms,
            "commit": commit,
            "gates": {
                name: {
                    "status": "passed",
                    "subject_sha256": POLICY.file_sha256(release_manifest),
                }
                for name in PUBLISHER.REQUIRED_GATES
            },
            "product": "machlet",
            "published_at": published_at,
            "schema_version": 1,
            "signing_scheme": "sigstore-keyless-v1",
            "version": version,
        }
        (publication / "publication-manifest.json").write_bytes(
            PUBLISHER.canonical_json(publication_manifest)
        )
        PUBLISHER.load_publication(publication)
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-input", required=True, type=Path)
    parser.add_argument("--signed", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        assemble(args.publication_input, args.signed, args.output)
    except (AssemblyError, PUBLISHER.PublicationError, OSError) as error:
        print(f"publication assembly: {error}", file=sys.stderr)
        return 1
    print(f"publication assembled: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
