#!/usr/bin/env python3
"""Tests for anonymous final-candidate gate coverage."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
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


MODULE = load("preview_smoke", ROOT / "scripts" / "preview-smoke.py")
DRY_RUN = load("preview_smoke_dry_run", ROOT / "scripts" / "create-dry-run-candidate.py")
VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"


class PreviewSmokeTests(unittest.TestCase):
    def test_gate_covers_six_archives_and_both_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            candidate = root / "candidate"
            DRY_RUN.create(
                candidate,
                VERSION,
                COMMIT,
                "https://downloads.example.com",
                1000,
                dt.datetime(2026, 8, 24, 20, 0, 0, tzinfo=dt.timezone.utc),
            )
            output = root / "gate"
            MODULE.verify(candidate / "publication", output, VERSION, COMMIT, RUN_URL)
            gate = json.loads(
                (output / "gate-preview-anonymous-downloads.json").read_text()
            )
            self.assertEqual(len(gate["subjects"]), 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
