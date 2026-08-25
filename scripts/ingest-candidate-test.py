#!/usr/bin/env python3
"""Tests for non-executing, fail-closed candidate extraction."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("ingest-candidate.py")
SPEC = importlib.util.spec_from_file_location("ingest_candidate", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class CandidateIngestionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def tar(self, members: dict[str, bytes], links: dict[str, str] | None = None) -> Path:
        archive = self.root / "candidate.tar.gz"
        with tarfile.open(archive, "w:gz") as handle:
            for name, content in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(content)
                info.mode = 0o644
                handle.addfile(info, io.BytesIO(content))
            for name, target in (links or {}).items():
                info = tarfile.TarInfo(name)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                handle.addfile(info)
        return archive

    @staticmethod
    def valid_members() -> dict[str, bytes]:
        members = {
            "publication/publication-manifest.json": b"{}\n",
            "publication/archive.zip": b"binary bytes",
        }
        members.update(
            {f"evidence/gate-{name}.json": b"{}\n" for name in MODULE.PROMOTION_GATES}
        )
        return members

    def test_valid_tar_is_extracted_as_data(self) -> None:
        archive = self.tar(self.valid_members())
        output = self.root / "verified"
        MODULE.ingest(archive, self.digest(archive), output)
        self.assertEqual(
            (output / "publication" / "archive.zip").read_bytes(), b"binary bytes"
        )
        self.assertFalse((output / "publication" / "archive.zip").stat().st_mode & 0o111)

    def test_signing_root_uses_an_exact_separate_contract(self) -> None:
        archive = self.tar(
            {
                "candidate/signing-request.json": b"{}\n",
                "candidate/archive.zip": b"opaque final bytes",
            }
        )
        output = self.root / "signing"
        MODULE.ingest_roots(
            archive,
            self.digest(archive),
            output,
            frozenset({"candidate"}),
            frozenset({"candidate/signing-request.json"}),
        )
        self.assertEqual(
            (output / "candidate" / "archive.zip").read_bytes(),
            b"opaque final bytes",
        )

    def test_digest_mismatch_fails(self) -> None:
        archive = self.tar(self.valid_members())
        with self.assertRaisesRegex(MODULE.CandidateError, "does not match"):
            MODULE.ingest(archive, "0" * 64, self.root / "verified")

    def test_traversal_and_links_fail(self) -> None:
        members = self.valid_members()
        members["publication/../../escape"] = b"escape"
        archive = self.tar(members)
        with self.assertRaisesRegex(MODULE.CandidateError, "unsafe"):
            MODULE.ingest(archive, self.digest(archive), self.root / "traversal")

        archive.unlink()
        archive = self.tar(
            self.valid_members(),
            {"publication/link": "/etc/passwd"},
        )
        with self.assertRaisesRegex(MODULE.CandidateError, "link or special"):
            MODULE.ingest(archive, self.digest(archive), self.root / "link")

    def test_source_and_private_disclosure_fail(self) -> None:
        members = self.valid_members()
        members["publication/main.go"] = b"package main\n"
        archive = self.tar(members)
        with self.assertRaisesRegex(MODULE.CandidateError, "source filename"):
            MODULE.ingest(archive, self.digest(archive), self.root / "source")

        archive.unlink()
        members = self.valid_members()
        members["evidence/record.json"] = (
            b'{"source":"github.com/robo9-cloud/' + b'go-vm-cli"}\n'
        )
        archive = self.tar(members)
        with self.assertRaisesRegex(MODULE.CandidateError, "disclosure"):
            MODULE.ingest(archive, self.digest(archive), self.root / "disclosure")

    def test_unexpected_root_and_existing_output_fail(self) -> None:
        members = self.valid_members()
        members["extra/file.txt"] = b"extra"
        archive = self.tar(members)
        with self.assertRaisesRegex(MODULE.CandidateError, "unexpected path"):
            MODULE.ingest(archive, self.digest(archive), self.root / "extra")

        output = self.root / "existing"
        output.mkdir()
        with self.assertRaisesRegex(MODULE.CandidateError, "already exists"):
            MODULE.ingest(archive, self.digest(archive), output)

    def test_zip_symlink_fails(self) -> None:
        archive = self.root / "candidate.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            for name, content in self.valid_members().items():
                handle.writestr(name, content)
            info = zipfile.ZipInfo("publication/link")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            handle.writestr(info, "/etc/passwd")
        with self.assertRaisesRegex(MODULE.CandidateError, "symbolic link"):
            MODULE.ingest(archive, self.digest(archive), self.root / "zip-link")


if __name__ == "__main__":
    unittest.main(verbosity=2)
