#!/usr/bin/env python3
"""Tests for exact macOS submission retention and notarization evidence."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("macos-signing.py")
SPEC = importlib.util.spec_from_file_location("macos_signing", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"
IDENTITY = "Developer ID Application: Machlet Test (TEAM123456)"
TEAM = "TEAM123456"


class MacOSSigningTests(unittest.TestCase):
    @staticmethod
    def macho(architecture: str, suffix: bytes = b"") -> bytes:
        return b"\xcf\xfa\xed\xfe" + MODULE.MACHO_CPUS[architecture].to_bytes(4, "little") + bytes(248) + suffix

    @staticmethod
    def write_tar(path: Path, content: bytes) -> None:
        info = tarfile.TarInfo(MODULE.MEMBER)
        info.size = len(content)
        info.mode = 0o755
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mtime = MODULE.FIXED_ARCHIVE_TIME
        with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            archive.addfile(info, io.BytesIO(content))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.candidate = self.root / "candidate"
        self.candidate.mkdir()
        subjects = []
        for name, media_type in sorted(MODULE.POLICY.expected_subjects(VERSION).items()):
            if "_darwin_" in name and name.endswith(".tar.gz"):
                architecture = "arm64" if "_arm64." in name else "amd64"
                self.write_tar(self.candidate / name, self.macho(architecture, name.encode()))
            else:
                (self.candidate / name).write_bytes(f"opaque final {name}\n".encode())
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

    def signed_work(self, accepted: bool = True) -> Path:
        work = self.root / "work"
        MODULE.prepare(self.candidate, work)
        for index, architecture in enumerate(MODULE.ARCHITECTURES):
            executable = work / architecture / MODULE.MEMBER
            executable.write_bytes(executable.read_bytes() + b" signed")
            executable.chmod(0o755)
        MODULE.package_submissions(work)
        for index, architecture in enumerate(MODULE.ARCHITECTURES):
            native = work / architecture
            result = {
                "id": f"0000000{index + 1}-0000-4000-8000-00000000000{index + 1}",
                "status": "Accepted" if accepted else "Invalid",
            }
            (native / "notary.json").write_text(json.dumps(result), encoding="utf-8")
            (native / "codesign.txt").write_text(
                f"Authority={IDENTITY}\nTeamIdentifier={TEAM}\nTimestamp=Aug 24, 2026\n",
                encoding="utf-8",
            )
            (native / "certificate.der").write_bytes(b"certificate" + architecture.encode())
            if accepted:
                MODULE.record(
                    work,
                    architecture,
                    native / "notary.json",
                    native / "codesign.txt",
                    native / "certificate.der",
                    IDENTITY,
                    TEAM,
                )
        return work

    def test_exact_accepted_submission_is_distributed(self) -> None:
        work = self.signed_work()
        before = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (work / "submissions").iterdir()
        }
        output = self.root / "output"
        MODULE.finalize(
            work,
            output,
            RUN_URL,
            dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc),
        )
        after = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in output.iterdir()
            if path.suffix == ".zip"
        }
        self.assertEqual(before, after)
        evidence = json.loads((output / "macos-signing-evidence.json").read_text())
        self.assertEqual(evidence["workflow_identity"], MODULE.WORKFLOW_IDENTITY)
        self.assertEqual(len(evidence["platforms"]), 2)

    def test_rejected_notarization_produces_no_verification(self) -> None:
        work = self.signed_work(accepted=False)
        native = work / "amd64"
        with self.assertRaisesRegex(MODULE.MacOSSigningError, "not accepted"):
            MODULE.record(
                work,
                "amd64",
                native / "notary.json",
                native / "codesign.txt",
                native / "certificate.der",
                IDENTITY,
                TEAM,
            )
        self.assertFalse((native / "verification.json").exists())

    def test_post_notary_executable_change_is_rejected(self) -> None:
        work = self.signed_work()
        executable = work / "amd64" / MODULE.MEMBER
        executable.write_bytes(executable.read_bytes() + b" changed after notarization")
        output = self.root / "output"
        with self.assertRaisesRegex(MODULE.MacOSSigningError, "accepted ZIP"):
            MODULE.finalize(work, output, RUN_URL)
        self.assertFalse(output.exists())

    def test_archive_name_must_match_macho_cpu(self) -> None:
        archive = self.candidate / f"machlet_{VERSION}_darwin_amd64.tar.gz"
        archive.unlink()
        self.write_tar(archive, self.macho("arm64"))
        request_path = self.candidate / "signing-request.json"
        request = json.loads(request_path.read_text())
        for subject in request["subjects"]:
            if subject["name"] == archive.name:
                payload = archive.read_bytes()
                subject["sha256"] = hashlib.sha256(payload).hexdigest()
                subject["size"] = len(payload)
        request_path.write_bytes(MODULE.POLICY.canonical_json(request))
        with self.assertRaisesRegex(MODULE.MacOSSigningError, "architecture conflicts"):
            MODULE.prepare(self.candidate, self.root / "work")


if __name__ == "__main__":
    unittest.main(verbosity=2)
