#!/usr/bin/env python3
"""Authorize the exact hosted release-control workflow invocation."""

from __future__ import annotations

import argparse
import re
import sys


REPOSITORY = "robo9-cloud/machlet-release-control"
REF = "refs/heads/main"
EVENT = "workflow_dispatch"
RUNNER_ENVIRONMENT = "github-hosted"
RELEASE_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")


class AuthorizationError(ValueError):
    """An invocation does not match the immutable release identity."""


def authorize(
    repository: str,
    ref: str,
    event: str,
    runner_environment: str,
    release_id: str,
    commit: str,
) -> None:
    if repository != REPOSITORY:
        raise AuthorizationError("repository identity is unauthorized")
    if ref != REF:
        raise AuthorizationError("only the protected main ref is authorized")
    if event != EVENT:
        raise AuthorizationError("only a manual workflow dispatch is authorized")
    if runner_environment != RUNNER_ENVIRONMENT:
        raise AuthorizationError("only a fresh GitHub-hosted runner is authorized")
    if not RELEASE_PATTERN.fullmatch(release_id):
        raise AuthorizationError("release ID is invalid")
    if not COMMIT_PATTERN.fullmatch(commit) or not release_id.endswith(commit[:12]):
        raise AuthorizationError("release ID and full commit do not match")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--event", required=True)
    parser.add_argument("--runner-environment", required=True)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        authorize(
            args.repository,
            args.ref,
            args.event,
            args.runner_environment,
            args.release_id,
            args.commit,
        )
    except AuthorizationError as error:
        print(f"release authorization: {error}", file=sys.stderr)
        return 1
    print("release invocation authorized")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
