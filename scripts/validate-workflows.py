#!/usr/bin/env python3
"""Enforce hosted, immutable, least-authority release workflows."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIRECTORY = ROOT / ".github" / "workflows"
PINNED_USE = re.compile(r"^\s*uses:\s+[^\s@]+@[0-9a-f]{40}(?:\s+#.*)?$")


def require(contents: str, value: str, filename: str, failures: list[str]) -> None:
    if value not in contents:
        failures.append(f"{filename} is missing required policy: {value}")


def validate() -> list[str]:
    failures: list[str] = []
    workflows = sorted(WORKFLOW_DIRECTORY.glob("*.yml"))
    if not workflows:
        return ["no workflows found"]
    for workflow in workflows:
        contents = workflow.read_text(encoding="utf-8")
        for line_number, line in enumerate(contents.splitlines(), start=1):
            if "uses:" in line and not PINNED_USE.fullmatch(line):
                failures.append(
                    f"{workflow.name}:{line_number} action reference is not pinned to 40 hex"
                )
        for forbidden in (
            "self-hosted",
            "pull_request_target",
            "repository_dispatch",
            "actions/checkout@main",
            "curl |",
            "wget |",
        ):
            if forbidden in contents:
                failures.append(f"{workflow.name} contains forbidden token: {forbidden}")
        hosted_images = ("runs-on: ubuntu-24.04", "runs-on: windows-2025", "runs-on: macos-15")
        if "runs-on:" in contents and not any(image in contents for image in hosted_images):
            failures.append(f"{workflow.name} must use the declared GitHub-hosted image")

    promote = WORKFLOW_DIRECTORY / "promote-release.yml"
    if not promote.is_file():
        failures.append("promote-release.yml is missing")
        return failures
    contents = promote.read_text(encoding="utf-8")
    for value in (
        "workflow_dispatch:",
        "permissions: {}",
        "group: machlet-stable-promotion",
        "cancel-in-progress: false",
        "environment: production-signing",
        "GITHUB_REPOSITORY",
        "scripts/authorize-invocation.py",
        "persist-credentials: false",
        "aws-actions/configure-aws-credentials@61815dcd50bd041e203e49132bacad1fd04d2708",
        "--dry-run",
    ):
        require(contents, value, promote.name, failures)
    if re.search(r"^\s{2}(?:push|pull_request|schedule):", contents, re.MULTILINE):
        failures.append("promote-release.yml must be manual-only")
    aws_position = contents.find("aws-actions/configure-aws-credentials@")
    environment_position = contents.find("environment: production-signing")
    if aws_position < 0 or environment_position < 0 or aws_position < environment_position:
        failures.append("cloud credentials must occur only after the protected environment")
    if contents.count("aws-actions/configure-aws-credentials@") != 1:
        failures.append("exactly one cloud credential action is allowed")

    provenance = WORKFLOW_DIRECTORY / "sign-provenance.yml"
    if not provenance.is_file():
        failures.append("sign-provenance.yml is missing")
    else:
        provenance_contents = provenance.read_text(encoding="utf-8")
        for value in (
            "workflow_dispatch:",
            "permissions: {}",
            "environment: production-signing",
            "runs-on: ubuntu-24.04",
            "id-token: write",
            "scripts/authorize-invocation.py",
            "scripts/ingest-signing-candidate.py",
            "scripts/sign-provenance.py",
            "persist-credentials: false",
        ):
            require(provenance_contents, value, provenance.name, failures)
        if re.search(
            r"^\s{2}(?:push|pull_request|schedule):", provenance_contents, re.MULTILINE
        ):
            failures.append("sign-provenance.yml must be manual-only")

    macos = WORKFLOW_DIRECTORY / "sign-macos.yml"
    if macos.is_file():
        macos_contents = macos.read_text(encoding="utf-8")
        for value in (
            "workflow_dispatch:",
            "permissions: {}",
            "environment: production-signing",
            "runs-on: macos-15",
            "scripts/authorize-invocation.py",
            "scripts/macos-signing.py",
            "codesign --verify --strict --verbose=2",
            "spctl --assess --type execute --verbose=4",
            "xcrun notarytool submit",
            "security delete-keychain",
            "persist-credentials: false",
        ):
            require(macos_contents, value, macos.name, failures)
        if "id-token: write" in macos_contents:
            failures.append("sign-macos.yml must not request GitHub OIDC authority")
        if re.search(r"^\s{2}(?:push|pull_request|schedule):", macos_contents, re.MULTILINE):
            failures.append("sign-macos.yml must be manual-only")

    authorization = (ROOT / "scripts" / "authorize-invocation.py").read_text(
        encoding="utf-8"
    )
    for value in (
        'REPOSITORY = "robo9-cloud/machlet-release-control"',
        'REF = "refs/heads/main"',
        'EVENT = "workflow_dispatch"',
        'RUNNER_ENVIRONMENT = "github-hosted"',
    ):
        if value not in authorization:
            failures.append(f"authorization policy is missing exact claim: {value}")

    windows = WORKFLOW_DIRECTORY / "sign-windows.yml"
    if windows.is_file():
        windows_contents = windows.read_text(encoding="utf-8")
        for value in (
            "workflow_dispatch:",
            "permissions: {}",
            "environment: production-signing",
            "runs-on: windows-2025",
            "id-token: write",
            "scripts/authorize-invocation.py",
            "scripts/windows-signing.py",
            "scripts/verify-authenticode.ps1",
            "cache-dependencies: false",
            "persist-credentials: false",
        ):
            require(windows_contents, value, windows.name, failures)
        if re.search(r"^\s{2}(?:push|pull_request|schedule):", windows_contents, re.MULTILINE):
            failures.append("sign-windows.yml must be manual-only")

    codeowners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    for sensitive in ("/.github/workflows/", "/scripts/", "/schemas/", "/trust/"):
        if sensitive not in codeowners:
            failures.append(f"CODEOWNERS does not protect {sensitive}")
    return failures


def main() -> int:
    failures = validate()
    if failures:
        for failure in failures:
            print(f"workflow policy: {failure}", file=sys.stderr)
        return 1
    print("workflow policy passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
