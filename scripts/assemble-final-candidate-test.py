#!/usr/bin/env python3
"""Tests for native-signed final candidate assembly."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("assemble-final-candidate.py")
SPEC = importlib.util.spec_from_file_location("assemble_final_candidate", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PUBLICATION = load(
    "assemble_publication_test_module", Path(__file__).with_name("assemble-publication.py")
)
GATES = load("assemble_publication_test_gates", Path(__file__).with_name("release-gate.py"))

VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
RUN_URL = "https://github.com/robo9-cloud/machlet-release-control/actions/runs/1000"


def write_tar(path: Path, content: bytes) -> None:
    info = tarfile.TarInfo("machlet")
    info.size = len(content)
    info.mode = 0o755
    info.uid = 0
    info.gid = 0
    info.mtime = MODULE.MACOS.FIXED_ARCHIVE_TIME
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        archive.addfile(info, io.BytesIO(content))


def pe(architecture: str) -> bytes:
    content = bytearray(256)
    content[:2] = b"MZ"
    content[0x3C:0x40] = (128).to_bytes(4, "little")
    content[128:132] = b"PE\0\0"
    content[132:134] = MODULE.WINDOWS.PE_MACHINES[architecture].to_bytes(2, "little")
    return bytes(content)


def macho(architecture: str) -> bytes:
    return b"\xcf\xfa\xed\xfe" + MODULE.MACOS.MACHO_CPUS[architecture].to_bytes(4, "little") + bytes(248)


class AssembleFinalCandidateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.raw = self.root / "raw"
        self.raw.mkdir()
        request_subjects = []
        for name, media_type in sorted(MODULE.POLICY.expected_subjects(VERSION).items()):
            path = self.raw / name
            if name.endswith(".cdx.json"):
                path.write_text(
                    json.dumps(
                        {
                            "bomFormat": "CycloneDX",
                            "components": [],
                            "metadata": {"component": {"hashes": [{"alg": "SHA-256", "content": "0" * 64}]}},
                            "specVersion": "1.6",
                        }
                    ),
                    encoding="utf-8",
                )
            elif name.endswith(".tar.gz"):
                architecture = "arm64" if "_arm64." in name else "amd64"
                content = macho(architecture) if "_darwin_" in name else b"linux executable"
                write_tar(path, content)
            elif name.endswith(".zip"):
                architecture = "arm64" if "_arm64." in name else "amd64"
                MODULE.WINDOWS.write_zip(path, pe(architecture))
            else:
                path.write_bytes((name + "\n").encode())
            request_subjects.append(
                {
                    "media_type": media_type,
                    "name": name,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "size": path.stat().st_size,
                }
            )
        request = {
            "product": "machlet",
            "release": {"commit": COMMIT, "id": VERSION},
            "schema_version": 1,
            "subjects": request_subjects,
        }
        (self.raw / "signing-request.json").write_bytes(MODULE.POLICY.canonical_json(request))

        windows_work = self.root / "windows-work"
        MODULE.WINDOWS.prepare(self.raw, windows_work)
        certificate = {
            "issuer": "Example public CA",
            "not_after": "2027-08-24T00:00:00Z",
            "not_before": "2026-08-24T00:00:00Z",
            "subject": "Machlet test signer",
            "thumbprint": "A" * 40,
        }
        for architecture in MODULE.WINDOWS.ARCHITECTURES:
            executable = windows_work / architecture / "machlet.exe"
            executable.write_bytes(executable.read_bytes() + b" signed")
            verification = {
                "architecture": architecture,
                "authenticode_status": "Valid",
                "certificate": certificate,
                "schema_version": 1,
                "signtool_valid": True,
                "timestamp": {**certificate, "subject": "Timestamp CA"},
            }
            (windows_work / architecture / "verification.json").write_text(json.dumps(verification))
        self.windows = self.root / "windows"
        MODULE.WINDOWS.package(windows_work, self.windows, RUN_URL, dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc))

        macos_work = self.root / "macos-work"
        MODULE.MACOS.prepare(self.raw, macos_work)
        MODULE.MACOS_IDENTITY = "Developer ID Application: Machlet Test (TEAM123456)"
        for index, architecture in enumerate(MODULE.MACOS.ARCHITECTURES):
            executable = macos_work / architecture / "machlet"
            executable.write_bytes(executable.read_bytes() + b" signed")
            executable.chmod(0o755)
        MODULE.MACOS.package_submissions(macos_work)
        for index, architecture in enumerate(MODULE.MACOS.ARCHITECTURES):
            native = macos_work / architecture
            (native / "notary.json").write_text(json.dumps({"id": f"0000000{index + 1}-0000-4000-8000-00000000000{index + 1}", "status": "Accepted"}))
            (native / "codesign.txt").write_text(f"Authority={MODULE.MACOS_IDENTITY}\nTeamIdentifier=TEAM123456\nTimestamp=Aug 24, 2026\n")
            (native / "certificate.der").write_bytes(b"certificate")
            MODULE.MACOS.record(macos_work, architecture, native / "notary.json", native / "codesign.txt", native / "certificate.der", MODULE.MACOS_IDENTITY, "TEAM123456")
        self.macos = self.root / "macos"
        MODULE.MACOS.finalize(macos_work, self.macos, RUN_URL, dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_final_candidate_uses_notarized_zips_and_updated_contract(self) -> None:
        output = self.assemble_final()
        MODULE.POLICY.load_request(output / "candidate", final=True)
        self.assertTrue((output / "candidate" / f"machlet_{VERSION}_darwin_arm64.zip").is_file())
        self.assertFalse((output / "candidate" / f"machlet_{VERSION}_darwin_arm64.tar.gz").exists())

    def test_release_metadata_requires_exact_nonempty_fields(self) -> None:
        metadata = {
            "base_url": "https://downloads.example.com",
            "channel": "stable",
            "homepage_url": "https://downloads.example.com",
            "linux_minimum": "5.15",
            "macos_minimum": "13",
            "published_at": "2026-08-24T20:00:00Z",
            "support_url": "https://downloads.example.com/support",
            "terms_url": "https://downloads.example.com/terms/free-use-v1",
            "terms_version": "free-use-v1",
            "windows_minimum": "10.0.17763",
        }
        self.assertEqual(MODULE.parse_release_metadata(json.dumps(metadata)), metadata)
        metadata["unexpected"] = "value"
        with self.assertRaises(MODULE.AssemblyError):
            MODULE.parse_release_metadata(json.dumps(metadata))

    def assemble_final(self) -> Path:
        output = self.root / "final"
        MODULE.assemble(
            self.raw, self.windows, self.macos, output, VERSION, COMMIT, "stable",
            "https://downloads.example.com", "https://downloads.example.com/terms/free-use-v1",
            "free-use-v1", "https://downloads.example.com", "https://downloads.example.com/support",
            "2026-08-24T20:00:00Z", "5.15", "13", "10.0.17763", True,
        )
        return output

    @staticmethod
    def fake_cosign(command: list[str], **unused: object) -> subprocess.CompletedProcess[str]:
        if command[1] == "sign-blob":
            bundle = Path(command[command.index("--bundle") + 1])
            bundle.write_text('{"synthetic":"bundle"}\n', encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    def test_signed_result_becomes_a_valid_publication(self) -> None:
        final = self.assemble_final()
        signed = self.root / "signed"
        with mock.patch.object(MODULE.POLICY.subprocess, "run", side_effect=self.fake_cosign):
            MODULE.POLICY.sign(
                final / "candidate",
                signed,
                "cosign",
                RUN_URL,
                dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc),
            )
        subjects = [signed / name for name in MODULE.POLICY.expected_subjects(VERSION, final=True)]
        gate = GATES.build(
            "sigstore-provenance", VERSION, COMMIT, RUN_URL, subjects,
            dt.datetime(2026, 8, 24, tzinfo=dt.timezone.utc),
        )
        (signed / "gate-sigstore-provenance.json").write_bytes(GATES.canonical_json(gate))
        output = self.root / "publication"
        PUBLICATION.assemble(final / "publication-input", signed, output)
        publication = PUBLICATION.PUBLISHER.load_publication(output / "publication")
        self.assertEqual(publication.version, VERSION)


if __name__ == "__main__":
    unittest.main(verbosity=2)
