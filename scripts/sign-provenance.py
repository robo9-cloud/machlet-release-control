#!/usr/bin/env python3
"""Keylessly sign an exact Machlet candidate without exposing source metadata."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Mapping, Sequence


ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = (
    "https://github.com/robo9-cloud/machlet-release-control/"
    ".github/workflows/sign-release.yml@refs/heads/main"
)
RUN_URL_PATTERN = re.compile(
    r"^https://github\.com/robo9-cloud/machlet-release-control/actions/runs/[1-9][0-9]*$"
)
VERSION_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MEDIA_TYPES = {
    "application/gzip",
    "application/json",
    "application/zip",
    "text/plain; charset=utf-8",
}
MAXIMUM_SUBJECT_BYTES = 2 * 1024 * 1024 * 1024


class ProvenanceError(ValueError):
    """A signing request or result violates provenance policy."""


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n").encode()


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ProvenanceError("signing request contains a duplicate JSON key")
        result[key] = value
    return result


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def expected_subjects(version: str, final: bool = False) -> dict[str, str]:
    result = {"release-manifest.json": "application/json"}
    if final:
        result["update-manifest.json"] = "application/json"
    for operating_system in ("darwin", "linux", "windows"):
        for architecture in ("amd64", "arm64"):
            extension = (
                "zip"
                if operating_system == "windows" or (final and operating_system == "darwin")
                else "tar.gz"
            )
            media_type = "application/zip" if extension == "zip" else "application/gzip"
            result[f"machlet_{version}_{operating_system}_{architecture}.{extension}"] = media_type
            if not final:
                result[
                    f"machlet_{version}_{operating_system}_{architecture}.cdx.json"
                ] = "application/json"
    if not final:
        result.update(
            {
                "SHA256SUMS": "text/plain; charset=utf-8",
                "THIRD-PARTY-NOTICES.txt": "text/plain; charset=utf-8",
                "install.ps1": "text/plain; charset=utf-8",
                "install.sh": "text/plain; charset=utf-8",
                "uninstall.ps1": "text/plain; charset=utf-8",
                "uninstall.sh": "text/plain; charset=utf-8",
            }
        )
    return result


def load_request(
    directory: Path, final: bool = False
) -> tuple[str, str, list[dict[str, object]]]:
    try:
        directory = directory.resolve(strict=True)
    except OSError as error:
        raise ProvenanceError("signing candidate directory is unavailable") from error
    if not directory.is_dir() or directory.is_symlink():
        raise ProvenanceError("signing candidate must be a regular directory")
    request_path = directory / "signing-request.json"
    try:
        content = request_path.read_bytes()
        document = json.loads(content.decode(), object_pairs_hook=reject_duplicate_keys)
    except (OSError, UnicodeError, json.JSONDecodeError, ProvenanceError) as error:
        raise ProvenanceError("signing request is invalid") from error
    if not isinstance(document, dict) or content != canonical_json(document):
        raise ProvenanceError("signing request must be canonical JSON")
    if set(document) != {"product", "release", "schema_version", "subjects"}:
        raise ProvenanceError("signing request fields changed")
    if document.get("schema_version") != 1 or document.get("product") != "machlet":
        raise ProvenanceError("signing request product or schema is unsupported")
    release = document.get("release")
    if not isinstance(release, dict) or set(release) != {"commit", "id"}:
        raise ProvenanceError("signing request release identity is invalid")
    version = release.get("id")
    commit = release.get("commit")
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise ProvenanceError("signing request release ID is invalid")
    try:
        dt.datetime.strptime(version[:10], "%Y.%m.%d")
    except ValueError as error:
        raise ProvenanceError("signing request release date is invalid") from error
    if (
        not isinstance(commit, str)
        or not COMMIT_PATTERN.fullmatch(commit)
        or not version.endswith(commit[:12])
    ):
        raise ProvenanceError("signing request release and commit do not match")
    subjects = document.get("subjects")
    expected = expected_subjects(version, final=final)
    if not isinstance(subjects, list) or len(subjects) != len(expected):
        raise ProvenanceError("signing request subject allowlist is incomplete")
    validated: list[dict[str, object]] = []
    names: list[str] = []
    for raw in subjects:
        if not isinstance(raw, dict) or set(raw) != {"media_type", "name", "sha256", "size"}:
            raise ProvenanceError("signing request subject fields changed")
        name = raw.get("name")
        digest = raw.get("sha256")
        size = raw.get("size")
        media_type = raw.get("media_type")
        if not isinstance(name, str) or expected.get(name) != media_type:
            raise ProvenanceError("signing request contains an unexpected subject")
        if (
            not isinstance(digest, str)
            or not SHA256_PATTERN.fullmatch(digest)
            or not isinstance(size, int)
            or not 1 <= size <= MAXIMUM_SUBJECT_BYTES
            or media_type not in MEDIA_TYPES
        ):
            raise ProvenanceError(f"signing request subject {name!r} metadata is invalid")
        path = directory / name
        if not path.is_file() or path.is_symlink():
            raise ProvenanceError(f"signing request subject {name!r} is unavailable")
        if path.stat().st_size != size or file_sha256(path) != digest:
            raise ProvenanceError(f"signing request subject {name!r} digest conflicts")
        names.append(name)
        validated.append(dict(raw))
    if names != sorted(expected) or set(names) != set(expected):
        raise ProvenanceError("signing request subjects must be exact and sorted")
    if {path.name for path in directory.iterdir()} != set(expected) | {request_path.name}:
        raise ProvenanceError("signing candidate file allowlist changed")
    return version, commit, validated


def run_cosign(command: Sequence[str]) -> None:
    try:
        completed = subprocess.run(
            list(command),
            check=False,
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ProvenanceError("Cosign could not be executed") from error
    if completed.returncode != 0:
        raise ProvenanceError("Cosign signing or verification failed")


def sign(
    directory: Path,
    output: Path,
    cosign: str,
    run_url: str,
    verified_at: dt.datetime | None = None,
) -> None:
    version, commit, subjects = load_request(directory, final=True)
    if not RUN_URL_PATTERN.fullmatch(run_url):
        raise ProvenanceError("public workflow run URL is invalid")
    if output.exists():
        raise ProvenanceError("provenance output already exists")
    now = verified_at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if now.tzinfo != dt.timezone.utc:
        raise ProvenanceError("verification time must use UTC")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="provenance-", dir=output.parent.resolve()))
    signatures: list[dict[str, object]] = []
    try:
        for subject in subjects:
            name = str(subject["name"])
            source = directory / name
            copied = temporary / name
            shutil.copyfile(source, copied)
            bundle = temporary / f"{name}.sigstore.json"
            run_cosign((cosign, "sign-blob", "--yes", "--bundle", str(bundle), str(copied)))
            if not bundle.is_file() or bundle.is_symlink() or bundle.stat().st_size < 1:
                raise ProvenanceError("Cosign did not create a regular signature bundle")
            run_cosign(
                (
                    cosign,
                    "verify-blob",
                    "--bundle",
                    str(bundle),
                    "--certificate-identity",
                    IDENTITY,
                    "--certificate-oidc-issuer",
                    ISSUER,
                    str(copied),
                )
            )
            signatures.append(
                {
                    "bundle": {
                        "name": bundle.name,
                        "sha256": file_sha256(bundle),
                        "size": bundle.stat().st_size,
                    },
                    "subject": subject,
                }
            )
        evidence = {
            "issuer": ISSUER,
            "product": "machlet",
            "release": {"commit": commit, "id": version},
            "runner_environment": "github-hosted",
            "schema_version": 1,
            "signatures": signatures,
            "verified_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "workflow_identity": IDENTITY,
            "workflow_run_url": run_url,
        }
        (temporary / "provenance-evidence.json").write_bytes(canonical_json(evidence))
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--run-url", required=True)
    args = parser.parse_args()
    try:
        sign(args.directory, args.output, args.cosign, args.run_url)
    except (OSError, ProvenanceError) as error:
        print(f"provenance signing: {error}", file=sys.stderr)
        return 1
    print(f"provenance signing passed: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
