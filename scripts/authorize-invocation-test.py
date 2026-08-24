#!/usr/bin/env python3
"""Negative claim tests for release-control authorization."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("authorize-invocation.py")
SPEC = importlib.util.spec_from_file_location("authorize_invocation", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

COMMIT = "0123456789abcdef0123456789abcdef01234567"
RELEASE = "2026.08.24-0123456789ab"


class InvocationAuthorizationTests(unittest.TestCase):
    @staticmethod
    def authorize(**overrides: str) -> None:
        values = {
            "repository": MODULE.REPOSITORY,
            "ref": MODULE.REF,
            "event": MODULE.EVENT,
            "runner_environment": MODULE.RUNNER_ENVIRONMENT,
            "release_id": RELEASE,
            "commit": COMMIT,
        }
        values.update(overrides)
        MODULE.authorize(**values)

    def test_exact_invocation_is_accepted(self) -> None:
        self.authorize()

    def test_fork_pull_request_ref_and_self_hosted_are_rejected(self) -> None:
        cases = (
            {"repository": "fork-owner/machlet-release-control"},
            {"event": "pull_request"},
            {"ref": "refs/heads/feature"},
            {"ref": "refs/tags/2026.08.24-0123456789ab"},
            {"runner_environment": "self-hosted"},
        )
        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(MODULE.AuthorizationError):
                    self.authorize(**values)

    def test_mismatched_or_truncated_commit_is_rejected(self) -> None:
        for commit in ("f" * 40, COMMIT[:12]):
            with self.subTest(commit=commit):
                with self.assertRaises(MODULE.AuthorizationError):
                    self.authorize(commit=commit)


if __name__ == "__main__":
    unittest.main(verbosity=2)
