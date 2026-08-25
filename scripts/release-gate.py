#!/usr/bin/env python3
"""Create one canonical release-gate record bound to exact public subjects."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path


VERSION_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
RUN_URL_PATTERN = re.compile(
    r"^https://github\.com/robo9-cloud/machlet-release-control/actions/runs/[1-9][0-9]*$"
)
WORKFLOWS = {
    "binary-terms": "verify-candidate.yml",
    "release-audit": "verify-candidate.yml",
    "dependency-compliance": "verify-candidate.yml",
    "disclosure-audit": "verify-candidate.yml",
    "native-linux-amd64": "qualify-platforms.yml",
    "native-linux-arm64": "qualify-platforms.yml",
    "native-windows-amd64": "qualify-platforms.yml",
    "native-windows-arm64": "qualify-platforms.yml",
    "native-darwin-amd64": "qualify-platforms.yml",
    "native-darwin-arm64": "qualify-platforms.yml",
    "authenticode-windows-amd64": "sign-windows.yml",
    "authenticode-windows-arm64": "sign-windows.yml",
    "notarization-darwin-amd64": "sign-macos.yml",
    "notarization-darwin-arm64": "sign-macos.yml",
    "sigstore-provenance": "sign-release.yml",
    "public-docs": "verify-candidate.yml",
    "preview-anonymous-downloads": "preview-smoke.yml",
}


class GateError(ValueError):
    """A gate request is ambiguous or outside release policy."""


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def subject(path: Path) -> dict[str, object]:
    try:
        path = path.resolve(strict=True)
    except OSError as error:
        raise GateError("gate subject is unavailable") from error
    if not path.is_file() or path.is_symlink():
        raise GateError("gate subject must be a regular file")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", path.name):
        raise GateError("gate subject filename is outside the allowlist")
    size = path.stat().st_size
    if not 1 <= size <= 2**31:
        raise GateError("gate subject size is outside policy")
    return {"name": path.name, "sha256": sha256(path), "size": size}


def build(
    gate: str,
    version: str,
    commit: str,
    run_url: str,
    paths: list[Path],
    verified_at: dt.datetime | None = None,
) -> dict[str, object]:
    workflow = WORKFLOWS.get(gate)
    if workflow is None:
        raise GateError("gate name is unsupported")
    if not VERSION_PATTERN.fullmatch(version):
        raise GateError("release ID is invalid")
    try:
        dt.datetime.strptime(version[:10], "%Y.%m.%d")
    except ValueError as error:
        raise GateError("release date is invalid") from error
    if not COMMIT_PATTERN.fullmatch(commit) or not version.endswith(commit[:12]):
        raise GateError("release commit does not match its ID")
    if not RUN_URL_PATTERN.fullmatch(run_url):
        raise GateError("workflow run URL is invalid")
    if not paths:
        raise GateError("gate must cover at least one subject")
    subjects = [subject(path) for path in paths]
    names = [str(item["name"]) for item in subjects]
    if len(names) != len(set(names)):
        raise GateError("gate subject names are duplicated")
    subjects.sort(key=lambda item: str(item["name"]))
    now = verified_at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if now.tzinfo != dt.timezone.utc or now.microsecond:
        raise GateError("gate verification time must use whole UTC seconds")
    return {
        "gate": gate,
        "producer": {
            "run_url": run_url,
            "runner_environment": "github-hosted",
            "workflow_identity": (
                "https://github.com/robo9-cloud/machlet-release-control/"
                f".github/workflows/{workflow}@refs/heads/main"
            ),
        },
        "release": {"commit": commit, "id": version},
        "schema_version": 1,
        "status": "passed",
        "subjects": subjects,
        "verified_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gate", required=True, choices=sorted(WORKFLOWS))
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--subject", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise GateError("gate output already exists")
        document = build(
            args.gate, args.release_id, args.commit, args.run_url, args.subject
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("xb") as output:
            output.write(canonical_json(document))
    except (GateError, OSError) as error:
        print(f"release gate: {error}", file=sys.stderr)
        return 1
    print(f"release gate passed: {args.gate}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
