#!/usr/bin/env python3
"""Tests for exact subject binding and immediate Sigstore verification."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("sign-provenance.py")
SPEC = importlib.util.spec_from_file_location("sign_provenance", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "2026.08.24-0123456789ab"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"


class ProvenanceSigningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.candidate = self.root / "candidate"
        self.candidate.mkdir()
        subjects = []
        for name, media_type in sorted(
            MODULE.expected_subjects(VERSION, final=True).items()
        ):
            content = f"final artifact {name}\n".encode()
            (self.candidate / name).write_bytes(content)
            subjects.append(
                {
                    "media_type": media_type,
                    "name": name,
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "size": len(content),
                }
            )
        request = {
            "product": "machlet",
            "release": {"commit": COMMIT, "id": VERSION},
            "schema_version": 1,
            "subjects": subjects,
        }
        (self.candidate / "signing-request.json").write_bytes(
            MODULE.canonical_json(request)
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def fake_cosign(command: list[str], **unused: object) -> subprocess.CompletedProcess[str]:
        if command[1] == "sign-blob":
            bundle = Path(command[command.index("--bundle") + 1])
            bundle.write_text('{"synthetic":"bundle"}\n', encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    @mock.patch.object(MODULE.subprocess, "run")
    def test_all_subjects_are_signed_and_verified(self, runner: mock.Mock) -> None:
        runner.side_effect = self.fake_cosign
        output = self.root / "signed"
        MODULE.sign(
            self.candidate,
            output,
            "cosign",
            RUN_URL,
            dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc),
        )
        evidence = json.loads(
            (output / "provenance-evidence.json").read_text(encoding="utf-8")
        )
        self.assertEqual(evidence["workflow_identity"], MODULE.IDENTITY)
        self.assertEqual(len(evidence["signatures"]), 8)
        self.assertEqual(runner.call_count, 16)
        for call in runner.call_args_list[1::2]:
            command = call.args[0]
            self.assertIn(MODULE.IDENTITY, command)
            self.assertIn(MODULE.ISSUER, command)

    @mock.patch.object(MODULE.subprocess, "run")
    def test_conflicting_digest_fails_before_cosign(self, runner: mock.Mock) -> None:
        request_path = self.candidate / "signing-request.json"
        request = json.loads(request_path.read_text(encoding="utf-8"))
        request["subjects"][0]["sha256"] = "f" * 64
        request_path.write_bytes(MODULE.canonical_json(request))
        with self.assertRaisesRegex(MODULE.ProvenanceError, "digest conflicts"):
            MODULE.sign(self.candidate, self.root / "signed", "cosign", RUN_URL)
        runner.assert_not_called()

    @mock.patch.object(MODULE.subprocess, "run")
    def test_cosign_failure_leaves_no_partial_output(self, runner: mock.Mock) -> None:
        runner.return_value = subprocess.CompletedProcess([], 1, "", "failure")
        output = self.root / "signed"
        with self.assertRaisesRegex(MODULE.ProvenanceError, "Cosign"):
            MODULE.sign(self.candidate, output, "cosign", RUN_URL)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
