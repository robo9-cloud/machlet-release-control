#!/usr/bin/env python3
"""Tests for complete promotion-evidence assembly."""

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


MODULE = load(
    "assemble_promotion_evidence", ROOT / "scripts" / "assemble-promotion-evidence.py"
)
DRY_RUN = load(
    "assemble_promotion_dry_run", ROOT / "scripts" / "create-dry-run-candidate.py"
)
VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class AssemblePromotionEvidenceTests(unittest.TestCase):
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

    def test_all_gates_form_one_valid_statement(self) -> None:
        output = self.root / "assembled"
        MODULE.assemble(
            self.candidate / "publication",
            self.candidate / "evidence",
            output,
            "2026-08-24T20:00:00Z",
            "2026-08-25T20:00:00Z",
        )
        (output / "promotion-evidence.json.sigstore.json").write_text(
            '{"synthetic":true}\n', encoding="utf-8"
        )
        publication = MODULE.PUBLISHER.load_publication(
            self.candidate / "publication"
        )
        evidence = MODULE.EVIDENCE.load_evidence(
            output,
            publication,
            dt.datetime(2026, 8, 24, 21, 0, 0, tzinfo=dt.timezone.utc),
        )
        self.assertEqual(evidence.version, VERSION)

    def test_missing_gate_fails_closed(self) -> None:
        next((self.candidate / "evidence").iterdir()).unlink()
        with self.assertRaisesRegex(MODULE.AssemblyError, "incomplete"):
            MODULE.assemble(
                self.candidate / "publication",
                self.candidate / "evidence",
                self.root / "assembled",
                "2026-08-24T20:00:00Z",
                "2026-08-25T20:00:00Z",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
