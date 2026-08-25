#!/usr/bin/env python3
"""Tests for final-publication verification and gate generation."""

from __future__ import annotations

import datetime as dt
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MODULE = load("verify_publication", ROOT / "scripts" / "verify-publication.py")
DRY_RUN = load("verify_publication_dry_run", ROOT / "scripts" / "create-dry-run-candidate.py")
VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"


class VerifyPublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.candidate = self.root / "candidate"
        DRY_RUN.create(
            self.candidate,
            VERSION,
            COMMIT,
            "https://downloads.example.com",
            1000,
            dt.datetime(2026, 8, 24, 20, 0, 0, tzinfo=dt.timezone.utc),
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_complete_publication_emits_five_gates(self) -> None:
        output = self.root / "gates"
        MODULE.verify(
            self.candidate / "publication",
            output,
            VERSION,
            COMMIT,
            RUN_URL,
            check_urls=False,
        )
        self.assertEqual(
            {path.name for path in output.iterdir()},
            {
                "gate-binary-terms.json",
                "gate-release-audit.json",
                "gate-dependency-compliance.json",
                "gate-disclosure-audit.json",
                "gate-public-docs.json",
            },
        )

    def test_changed_identity_fails(self) -> None:
        with self.assertRaisesRegex(MODULE.VerificationError, "identity"):
            MODULE.verify(
                self.candidate / "publication",
                self.root / "gates",
                VERSION,
                "f" * 40,
                RUN_URL,
                check_urls=False,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
