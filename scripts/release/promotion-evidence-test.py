#!/usr/bin/env python3
"""Negative and coverage tests for stable-promotion evidence."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "release" / "promotion-evidence.py"
SPEC = importlib.util.spec_from_file_location("promotion_evidence", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

VERSION = "2026.08.24-0123456789ab"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
GENERATED_AT = "2026-08-24T19:30:00Z"
EXPIRES_AT = "2026-08-25T19:30:00Z"
NOW = dt.datetime(2026, 8, 24, 20, 0, 0, tzinfo=dt.timezone.utc)
PLATFORMS = {
    "linux_amd64",
    "linux_arm64",
    "windows_amd64",
    "windows_arm64",
    "darwin_amd64",
    "darwin_arm64",
}


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class PromotionEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        manifest_content = b'{"publication":true}\n'
        artifacts = []

        def add(name: str) -> None:
            content = (name + "\n").encode("utf-8")
            artifacts.append(
                SimpleNamespace(name=name, sha256=digest(content), size=len(content))
            )

        for platform in PLATFORMS:
            add(MODULE.expected_archive_name(VERSION, platform))
            add(f"machlet_{VERSION}_{platform}.cdx.json")
        for name in (
            "THIRD-PARTY-NOTICES.txt",
            "release-manifest.json",
            "update-manifest.json",
        ):
            add(name)
        self.publication = SimpleNamespace(
            version=VERSION,
            commit=COMMIT,
            terms_url="https://downloads.example.invalid/terms/free-use-v1",
            terms_version="free-use-v1",
            manifest_sha256=digest(manifest_content),
            manifest_content=manifest_content,
            artifacts=tuple(artifacts),
        )
        self.write_evidence()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def subject(self, name: str) -> dict[str, object]:
        subjects = MODULE.publication_subjects(self.publication)
        sha256, size = subjects[name]
        return {"name": name, "sha256": sha256, "size": size}

    def gate_subjects(self, name: str) -> list[dict[str, object]]:
        names: set[str] = set()
        if name in {
            "binary-terms",
            "release-audit",
            "dependency-compliance",
            "disclosure-audit",
            "public-docs",
        }:
            names.add("publication-manifest.json")
        platform = MODULE.PLATFORM_GATE_ARCHIVES.get(name)
        if platform:
            names.add(MODULE.expected_archive_name(VERSION, platform))
        if name == "dependency-compliance":
            names.add("THIRD-PARTY-NOTICES.txt")
            names.update(
                artifact.name
                for artifact in self.publication.artifacts
                if artifact.name.endswith(".cdx.json")
            )
        if name in {"sigstore-provenance", "preview-anonymous-downloads"}:
            names.update({"release-manifest.json", "update-manifest.json"})
            names.update(
                MODULE.expected_archive_name(VERSION, platform_name)
                for platform_name in PLATFORMS
            )
        return [self.subject(subject_name) for subject_name in sorted(names)]

    def write_evidence(self, gate_mutator=None, manifest_mutator=None) -> None:
        for entry in self.directory.iterdir():
            entry.unlink()
        references = []
        for index, name in enumerate(sorted(MODULE.REQUIRED_GATES)):
            gate = {
                "schema_version": 1,
                "gate": name,
                "status": "passed",
                "release": {
                    "id": VERSION,
                    "commit": COMMIT,
                },
                "verified_at": "2026-08-24T19:00:00Z",
                "producer": {
                    "workflow_identity": MODULE.workflow_identity(MODULE.GATE_WORKFLOWS[name]),
                    "run_url": (
                        "https://github.com/robo9-cloud/"
                        f"machlet-release-control/actions/runs/{1000 + index}"
                    ),
                    "runner_environment": "github-hosted",
                },
                "subjects": self.gate_subjects(name),
            }
            if gate_mutator is not None:
                gate_mutator(name, gate)
            content = MODULE.canonical_json(gate)
            filename = f"gate-{name}.json"
            (self.directory / filename).write_bytes(content)
            references.append(
                {
                    "name": name,
                    "file": filename,
                    "sha256": digest(content),
                    "size": len(content),
                }
            )
        manifest = {
            "schema_version": 1,
            "product": "machlet",
            "release": {
                "id": VERSION,
                "commit": COMMIT,
                "publication_manifest_sha256": self.publication.manifest_sha256,
            },
            "binary_terms": {
                "url": self.publication.terms_url,
                "version": self.publication.terms_version,
            },
            "generated_at": GENERATED_AT,
            "expires_at": EXPIRES_AT,
            "gates": references,
            "signature": {
                "scheme": "sigstore-keyless-v1",
                "bundle": "promotion-evidence.json.sigstore.json",
                "issuer": MODULE.SIGSTORE_ISSUER,
                "identity": MODULE.PROMOTION_IDENTITY,
            },
        }
        if manifest_mutator is not None:
            manifest_mutator(manifest)
        (self.directory / "promotion-evidence.json").write_bytes(
            MODULE.canonical_json(manifest)
        )
        (self.directory / "promotion-evidence.json.sigstore.json").write_text(
            '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}\n',
            encoding="utf-8",
        )

    def test_complete_evidence_is_accepted(self) -> None:
        evidence = MODULE.load_evidence(self.directory, self.publication, NOW)
        self.assertEqual(evidence.version, VERSION)
        self.assertEqual(len(evidence.files), len(MODULE.REQUIRED_GATES) + 2)

    def test_missing_gate_fails(self) -> None:
        def mutate(manifest):
            manifest["gates"].pop()

        self.write_evidence(manifest_mutator=mutate)
        with self.assertRaisesRegex(MODULE.EvidenceError, "gate set is incomplete"):
            MODULE.load_evidence(self.directory, self.publication, NOW)

    def test_stale_evidence_fails(self) -> None:
        stale_now = NOW + dt.timedelta(days=8)
        with self.assertRaisesRegex(MODULE.EvidenceError, "expired"):
            MODULE.load_evidence(self.directory, self.publication, stale_now)

    def test_other_workflow_fails(self) -> None:
        def mutate(name, gate):
            if name == "authenticode-windows-amd64":
                gate["producer"]["workflow_identity"] = MODULE.workflow_identity("other.yml")

        self.write_evidence(gate_mutator=mutate)
        with self.assertRaisesRegex(MODULE.EvidenceError, "unauthorized workflow"):
            MODULE.load_evidence(self.directory, self.publication, NOW)

    def test_platform_gate_must_cover_exact_archive(self) -> None:
        def mutate(name, gate):
            if name == "native-linux-arm64":
                archive = MODULE.expected_archive_name(VERSION, "linux_amd64")
                gate["subjects"] = [self.subject(archive)]

        self.write_evidence(gate_mutator=mutate)
        with self.assertRaisesRegex(MODULE.EvidenceError, "platform archive"):
            MODULE.load_evidence(self.directory, self.publication, NOW)

    def test_conflicting_publication_digest_fails(self) -> None:
        changed = copy.copy(self.publication)
        changed.manifest_sha256 = "f" * 64
        with self.assertRaisesRegex(MODULE.EvidenceError, "another publication"):
            MODULE.load_evidence(self.directory, changed, NOW)

    def test_unlisted_file_fails(self) -> None:
        (self.directory / "private-build.log").write_text("secret", encoding="utf-8")
        with self.assertRaisesRegex(MODULE.EvidenceError, "allowlist"):
            MODULE.load_evidence(self.directory, self.publication, NOW)

    def test_signature_verification_is_fail_closed(self) -> None:
        evidence = MODULE.load_evidence(self.directory, self.publication, NOW)
        with mock.patch.object(
            MODULE.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0),
        ) as run:
            MODULE.verify_signature(evidence, "cosign-pinned")
        command = run.call_args.args[0]
        self.assertEqual(command[:2], ["cosign-pinned", "verify-blob"])
        self.assertIn(MODULE.PROMOTION_IDENTITY, command)

        with mock.patch.object(
            MODULE.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=1),
        ):
            with self.assertRaisesRegex(MODULE.EvidenceError, "Sigstore verification failed"):
                MODULE.verify_signature(evidence, "cosign-pinned")


if __name__ == "__main__":
    unittest.main(verbosity=2)
