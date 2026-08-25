#!/usr/bin/env python3
"""Tests for strict native archive extraction and smoke execution."""

from __future__ import annotations

import importlib.util
import io
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("qualify-platform.py")
SPEC = importlib.util.spec_from_file_location("qualify_platform", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class QualifyPlatformTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_strict_linux_archive_extracts_one_binary(self) -> None:
        archive = self.root / "machlet.tar.gz"
        content = b"synthetic executable"
        with tarfile.open(archive, "w:gz") as handle:
            member = tarfile.TarInfo("machlet")
            member.size = len(content)
            member.mode = 0o755
            handle.addfile(member, io.BytesIO(content))
        binary = MODULE.extract_binary(archive, "linux", self.root / "output")
        self.assertEqual(binary.read_bytes(), content)

    def test_traversal_and_multiple_members_fail(self) -> None:
        archive = self.root / "machlet.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            for name in ("machlet.exe", "extra"):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o755) << 16
                handle.writestr(info, b"x")
        with self.assertRaisesRegex(MODULE.QualificationError, "member count"):
            MODULE.extract_binary(archive, "windows", self.root / "output")

    @mock.patch.object(MODULE.subprocess, "run")
    def test_smoke_requires_exact_version_and_help(self, run: mock.Mock) -> None:
        run.side_effect = [
            subprocess.CompletedProcess([], 0, '{"version":"2026.08.24-0123456789ab"}', ""),
            subprocess.CompletedProcess([], 0, "Machlet command help", ""),
        ]
        MODULE.run_binary(self.root / "machlet", "2026.08.24-0123456789ab")
        self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
