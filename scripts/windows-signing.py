#!/usr/bin/env python3
"""Prepare and deterministically package Authenticode-signed Machlet archives."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path


FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
WORKFLOW_IDENTITY = (
    "https://github.com/robo9-cloud/machlet-release-control/"
    ".github/workflows/sign-windows.yml@refs/heads/main"
)
RUN_URL_PATTERN = re.compile(
    r"^https://github\.com/robo9-cloud/machlet-release-control/actions/runs/[1-9][0-9]*$"
)
ARCHITECTURES = ("amd64", "arm64")
MEMBER = "machlet.exe"
PE_MACHINES = {"amd64": 0x8664, "arm64": 0xAA64}

PROVENANCE_PATH = Path(__file__).with_name("sign-provenance.py")
SPEC = importlib.util.spec_from_file_location("windows_candidate_policy", PROVENANCE_PATH)
assert SPEC is not None and SPEC.loader is not None
POLICY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = POLICY
SPEC.loader.exec_module(POLICY)


class WindowsSigningError(ValueError):
    """The Windows signing input, signature, or evidence violates policy."""


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def strict_zip_binary(path: Path) -> bytes:
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) != 1:
                raise WindowsSigningError("Windows archive member count changed")
            member = members[0]
            mode = member.external_attr >> 16
            if (
                member.filename != MEMBER
                or member.is_dir()
                or stat.S_IFMT(mode) != stat.S_IFREG
                or mode & 0o777 != 0o755
                or member.create_system != 3
                or member.flag_bits & 0x1
                or member.compress_type != zipfile.ZIP_DEFLATED
                or member.date_time != FIXED_ZIP_TIME
                or member.extra
                or member.comment
                or archive.comment
            ):
                raise WindowsSigningError("Windows archive metadata is outside policy")
            content = archive.read(member)
    except WindowsSigningError:
        raise
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise WindowsSigningError("Windows archive is invalid") from error
    if not content:
        raise WindowsSigningError("Windows executable is empty")
    return content


def pe_architecture(content: bytes) -> str:
    if len(content) < 64 or content[:2] != b"MZ":
        raise WindowsSigningError("Windows executable does not contain a DOS header")
    offset = int.from_bytes(content[0x3C:0x40], "little")
    if offset < 64 or offset + 6 > len(content) or content[offset : offset + 4] != b"PE\0\0":
        raise WindowsSigningError("Windows executable does not contain a valid PE header")
    machine = int.from_bytes(content[offset + 4 : offset + 6], "little")
    for architecture, expected in PE_MACHINES.items():
        if machine == expected:
            return architecture
    raise WindowsSigningError("Windows executable machine type is unsupported")


def write_zip(path: Path, content: bytes) -> None:
    info = zipfile.ZipInfo(MEMBER, date_time=FIXED_ZIP_TIME)
    info.create_system = 3
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (stat.S_IFREG | 0o755) << 16
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.writestr(info, content)


def prepare(candidate: Path, output: Path) -> None:
    version, commit, subjects = POLICY.load_request(candidate)
    if output.exists():
        raise WindowsSigningError("Windows signing work directory already exists")
    subject_index = {str(subject["name"]): subject for subject in subjects}
    temporary = Path(tempfile.mkdtemp(prefix="windows-signing-", dir=output.parent.resolve()))
    platforms = []
    try:
        for architecture in ARCHITECTURES:
            name = f"machlet_{version}_windows_{architecture}.zip"
            subject = subject_index.get(name)
            if subject is None:
                raise WindowsSigningError("Windows archive is absent from the signing request")
            archive = candidate / name
            executable = strict_zip_binary(archive)
            if pe_architecture(executable) != architecture:
                raise WindowsSigningError("Windows executable architecture conflicts with its archive")
            platform_directory = temporary / architecture
            platform_directory.mkdir()
            executable_path = platform_directory / MEMBER
            executable_path.write_bytes(executable)
            platforms.append(
                {
                    "architecture": architecture,
                    "archive": subject,
                    "unsigned_executable_sha256": sha256(executable),
                    "unsigned_executable_size": len(executable),
                }
            )
        state = {
            "platforms": platforms,
            "product": "machlet",
            "release": {"commit": commit, "id": version},
            "schema_version": 1,
        }
        (temporary / "windows-signing-state.json").write_bytes(POLICY.canonical_json(state))
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def load_verification(path: Path, architecture: str) -> dict[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise WindowsSigningError("native signature evidence is invalid") from error
    expected_fields = {
        "architecture",
        "authenticode_status",
        "certificate",
        "schema_version",
        "signtool_valid",
        "timestamp",
    }
    if not isinstance(document, dict) or set(document) != expected_fields:
        raise WindowsSigningError("native signature evidence fields changed")
    if (
        document.get("schema_version") != 1
        or document.get("architecture") != architecture
        or document.get("authenticode_status") != "Valid"
        or document.get("signtool_valid") is not True
    ):
        raise WindowsSigningError("native Authenticode verification did not pass")
    for field in ("certificate", "timestamp"):
        certificate = document.get(field)
        if not isinstance(certificate, dict) or set(certificate) != {
            "issuer",
            "not_after",
            "not_before",
            "subject",
            "thumbprint",
        }:
            raise WindowsSigningError(f"{field} certificate evidence is invalid")
        for value in certificate.values():
            if not isinstance(value, str) or not value.strip() or len(value) > 1024:
                raise WindowsSigningError(f"{field} certificate evidence is empty")
    return document


def package(work: Path, output: Path, run_url: str, now: dt.datetime | None = None) -> None:
    if not RUN_URL_PATTERN.fullmatch(run_url):
        raise WindowsSigningError("public Windows signing run URL is invalid")
    if output.exists():
        raise WindowsSigningError("Windows signing output already exists")
    try:
        state_content = (work / "windows-signing-state.json").read_bytes()
        state = json.loads(state_content.decode())
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise WindowsSigningError("Windows signing state is invalid") from error
    if not isinstance(state, dict) or state_content != POLICY.canonical_json(state):
        raise WindowsSigningError("Windows signing state is not canonical")
    platforms = state.get("platforms")
    release = state.get("release")
    if (
        set(state) != {"platforms", "product", "release", "schema_version"}
        or state.get("schema_version") != 1
        or state.get("product") != "machlet"
        or not isinstance(platforms, list)
        or len(platforms) != 2
        or not isinstance(release, dict)
    ):
        raise WindowsSigningError("Windows signing state fields changed")
    current = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if current.tzinfo != dt.timezone.utc:
        raise WindowsSigningError("Windows signing evidence time must use UTC")
    temporary = Path(tempfile.mkdtemp(prefix="windows-signed-", dir=output.parent.resolve()))
    evidence_platforms = []
    try:
        for index, architecture in enumerate(ARCHITECTURES):
            platform = platforms[index]
            if not isinstance(platform, dict) or platform.get("architecture") != architecture:
                raise WindowsSigningError("Windows signing platform order changed")
            executable_path = work / architecture / MEMBER
            if not executable_path.is_file() or executable_path.is_symlink():
                raise WindowsSigningError("signed Windows executable is unavailable")
            signed = executable_path.read_bytes()
            signed_digest = sha256(signed)
            if signed_digest == platform.get("unsigned_executable_sha256"):
                raise WindowsSigningError("Windows executable was not changed by signing")
            native = load_verification(work / architecture / "verification.json", architecture)
            archive_name = f"machlet_{release['id']}_windows_{architecture}.zip"
            archive_path = temporary / archive_name
            write_zip(archive_path, signed)
            evidence_platforms.append(
                {
                    "architecture": architecture,
                    "certificate": native["certificate"],
                    "signed_archive": {
                        "name": archive_name,
                        "sha256": POLICY.file_sha256(archive_path),
                        "size": archive_path.stat().st_size,
                    },
                    "signed_executable_sha256": signed_digest,
                    "signed_executable_size": len(signed),
                    "timestamp": native["timestamp"],
                    "unsigned_archive": platform["archive"],
                    "unsigned_executable_sha256": platform["unsigned_executable_sha256"],
                    "unsigned_executable_size": platform["unsigned_executable_size"],
                }
            )
        evidence = {
            "platforms": evidence_platforms,
            "product": "machlet",
            "release": release,
            "runner_environment": "github-hosted",
            "schema_version": 1,
            "verified_at": current.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "workflow_identity": WORKFLOW_IDENTITY,
            "workflow_run_url": run_url,
        }
        (temporary / "windows-signing-evidence.json").write_bytes(
            POLICY.canonical_json(evidence)
        )
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--candidate", required=True, type=Path)
    prepare_parser.add_argument("--output", required=True, type=Path)
    package_parser = subparsers.add_parser("package")
    package_parser.add_argument("--work", required=True, type=Path)
    package_parser.add_argument("--output", required=True, type=Path)
    package_parser.add_argument("--run-url", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.candidate, args.output)
        else:
            package(args.work, args.output, args.run_url)
    except (OSError, WindowsSigningError, POLICY.ProvenanceError) as error:
        print(f"Windows signing: {error}", file=sys.stderr)
        return 1
    print(f"Windows signing {args.command} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
