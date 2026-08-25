#!/usr/bin/env python3
"""Tests for exact release-gate subject and producer binding."""

from __future__ import annotations

import datetime as dt
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("release-gate.py")
SPEC = importlib.util.spec_from_file_location("release_gate", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"
NOW = dt.datetime(2026, 8, 24, 20, 0, 0, tzinfo=dt.timezone.utc)


class ReleaseGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.archive = self.root / f"machlet_{VERSION}_linux_amd64.tar.gz"
        self.archive.write_bytes(b"opaque release bytes\n")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_gate_is_bound_to_exact_subject_and_workflow(self) -> None:
        gate = MODULE.build(
            "native-linux-amd64", VERSION, COMMIT, RUN_URL, [self.archive], NOW
        )
        self.assertEqual(gate["release"], {"commit": COMMIT, "id": VERSION})
        self.assertEqual(gate["subjects"][0]["name"], self.archive.name)
        self.assertTrue(
            gate["producer"]["workflow_identity"].endswith(
                "/qualify-platforms.yml@refs/heads/main"
            )
        )

    def test_wrong_identity_and_duplicate_subject_fail(self) -> None:
        with self.assertRaisesRegex(MODULE.GateError, "commit"):
            MODULE.build(
                "native-linux-amd64", VERSION, "f" * 40, RUN_URL, [self.archive], NOW
            )
        with self.assertRaisesRegex(MODULE.GateError, "duplicated"):
            MODULE.build(
                "native-linux-amd64",
                VERSION,
                COMMIT,
                RUN_URL,
                [self.archive, self.archive],
                NOW,
            )

    def test_subject_must_be_regular_and_nonempty(self) -> None:
        empty = self.root / "empty.zip"
        empty.touch()
        with self.assertRaisesRegex(MODULE.GateError, "size"):
            MODULE.build(
                "native-windows-amd64", VERSION, COMMIT, RUN_URL, [empty], NOW
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
