#!/usr/bin/env python3
"""Tests for deterministic Windows archive signing boundaries."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("windows-signing.py")
SPEC = importlib.util.spec_from_file_location("windows_signing", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"


class WindowsSigningTests(unittest.TestCase):
    @staticmethod
    def pe(architecture: str, suffix: bytes = b"") -> bytes:
        content = bytearray(256)
        content[:2] = b"MZ"
        content[0x3C:0x40] = (128).to_bytes(4, "little")
        content[128:132] = b"PE\0\0"
        content[132:134] = MODULE.PE_MACHINES[architecture].to_bytes(2, "little")
        return bytes(content) + suffix

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.candidate = self.root / "candidate"
        self.candidate.mkdir()
        subjects = []
        for name, media_type in sorted(MODULE.POLICY.expected_subjects(VERSION).items()):
            if "_windows_" in name and name.endswith(".zip"):
                architecture = "arm64" if "_arm64." in name else "amd64"
                content = self.pe(architecture, b" unsigned " + name.encode())
                MODULE.write_zip(self.candidate / name, content)
            else:
                content = f"opaque final {name}\n".encode()
                (self.candidate / name).write_bytes(content)
            payload = (self.candidate / name).read_bytes()
            subjects.append(
                {
                    "media_type": media_type,
                    "name": name,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size": len(payload),
                }
            )
        request = {
            "product": "machlet",
            "release": {"commit": COMMIT, "id": VERSION},
            "schema_version": 1,
            "subjects": subjects,
        }
        (self.candidate / "signing-request.json").write_bytes(
            MODULE.POLICY.canonical_json(request)
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def native(architecture: str, status: str = "Valid") -> dict[str, object]:
        certificate = {
            "issuer": "Example public CA",
            "not_after": "2027-08-24T00:00:00Z",
            "not_before": "2026-08-24T00:00:00Z",
            "subject": "Machlet test signer",
            "thumbprint": "A" * 40,
        }
        timestamp = dict(certificate)
        timestamp["subject"] = "Example timestamp authority"
        return {
            "architecture": architecture,
            "authenticode_status": status,
            "certificate": certificate,
            "schema_version": 1,
            "signtool_valid": status == "Valid",
            "timestamp": timestamp,
        }

    def prepare_signed_work(self) -> Path:
        work = self.root / "work"
        MODULE.prepare(self.candidate, work)
        for architecture in MODULE.ARCHITECTURES:
            executable = work / architecture / MODULE.MEMBER
            executable.write_bytes(executable.read_bytes() + b"\nsigned")
            (work / architecture / "verification.json").write_text(
                json.dumps(self.native(architecture)), encoding="utf-8"
            )
        return work

    def test_prepare_and_package_binds_both_architectures(self) -> None:
        work = self.prepare_signed_work()
        output = self.root / "output"
        MODULE.package(
            work,
            output,
            RUN_URL,
            dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc),
        )
        evidence = json.loads(
            (output / "windows-signing-evidence.json").read_text(encoding="utf-8")
        )
        self.assertEqual(evidence["workflow_identity"], MODULE.WORKFLOW_IDENTITY)
        self.assertEqual(len(evidence["platforms"]), 2)
        for architecture in MODULE.ARCHITECTURES:
            archive = output / f"machlet_{VERSION}_windows_{architecture}.zip"
            self.assertTrue(MODULE.strict_zip_binary(archive).endswith(b"signed"))

    def test_invalid_native_status_leaves_no_output(self) -> None:
        work = self.prepare_signed_work()
        (work / "arm64" / "verification.json").write_text(
            json.dumps(self.native("arm64", "NotTrusted")), encoding="utf-8"
        )
        output = self.root / "output"
        with self.assertRaisesRegex(MODULE.WindowsSigningError, "did not pass"):
            MODULE.package(work, output, RUN_URL)
        self.assertFalse(output.exists())

    def test_archive_metadata_is_strict(self) -> None:
        archive = self.candidate / f"machlet_{VERSION}_windows_amd64.zip"
        archive.unlink()
        info = zipfile.ZipInfo(MODULE.MEMBER)
        info.create_system = 0
        info.external_attr = (stat.S_IFREG | 0o755) << 16
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr(info, b"unsigned")
        with self.assertRaisesRegex(MODULE.WindowsSigningError, "metadata"):
            MODULE.strict_zip_binary(archive)

    def test_archive_name_must_match_pe_machine(self) -> None:
        archive = self.candidate / f"machlet_{VERSION}_windows_amd64.zip"
        archive.unlink()
        MODULE.write_zip(archive, self.pe("arm64"))
        request_path = self.candidate / "signing-request.json"
        request = json.loads(request_path.read_text(encoding="utf-8"))
        for subject in request["subjects"]:
            if subject["name"] == archive.name:
                payload = archive.read_bytes()
                subject["sha256"] = hashlib.sha256(payload).hexdigest()
                subject["size"] = len(payload)
        request_path.write_bytes(MODULE.POLICY.canonical_json(request))
        with self.assertRaisesRegex(MODULE.WindowsSigningError, "architecture conflicts"):
            MODULE.prepare(self.candidate, self.root / "work")


if __name__ == "__main__":
    unittest.main(verbosity=2)
