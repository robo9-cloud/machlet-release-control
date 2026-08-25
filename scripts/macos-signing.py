#!/usr/bin/env python3
"""Prepare, notarize, and retain exact Developer ID-signed Machlet archives."""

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
import tarfile
import tempfile
import zipfile
from pathlib import Path


FIXED_ARCHIVE_TIME = 315532800
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
MEMBER = "machlet"
ARCHITECTURES = ("amd64", "arm64")
MACHO_CPUS = {"amd64": 0x01000007, "arm64": 0x0100000C}
WORKFLOW_IDENTITY = (
    "https://github.com/robo9-cloud/machlet-release-control/"
    ".github/workflows/sign-macos.yml@refs/heads/main"
)
RUN_URL_PATTERN = re.compile(
    r"^https://github\.com/robo9-cloud/machlet-release-control/actions/runs/[1-9][0-9]*$"
)
SUBMISSION_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

PROVENANCE_PATH = Path(__file__).with_name("sign-provenance.py")
SPEC = importlib.util.spec_from_file_location("macos_candidate_policy", PROVENANCE_PATH)
assert SPEC is not None and SPEC.loader is not None
POLICY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = POLICY
SPEC.loader.exec_module(POLICY)


class MacOSSigningError(ValueError):
    """The macOS signing, notarization, or Gatekeeper result violates policy."""


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def strict_tar_binary(path: Path) -> bytes:
    try:
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            if len(members) != 1:
                raise MacOSSigningError("macOS archive member count changed")
            member = members[0]
            if (
                member.name != MEMBER
                or not member.isfile()
                or member.issym()
                or member.islnk()
                or member.uid != 0
                or member.gid != 0
                or member.uname
                or member.gname
                or member.mode != 0o755
                or member.mtime != FIXED_ARCHIVE_TIME
                or member.pax_headers
            ):
                raise MacOSSigningError("macOS archive metadata is outside policy")
            source = archive.extractfile(member)
            if source is None:
                raise MacOSSigningError("macOS archive member cannot be read")
            content = source.read()
    except MacOSSigningError:
        raise
    except (OSError, RuntimeError, tarfile.TarError) as error:
        raise MacOSSigningError("macOS archive is invalid") from error
    if not content:
        raise MacOSSigningError("macOS executable is empty")
    return content


def macho_architecture(content: bytes) -> str:
    if len(content) < 8 or content[:4] != b"\xcf\xfa\xed\xfe":
        raise MacOSSigningError("macOS executable is not a little-endian 64-bit Mach-O")
    cpu = int.from_bytes(content[4:8], "little")
    for architecture, expected in MACHO_CPUS.items():
        if cpu == expected:
            return architecture
    raise MacOSSigningError("macOS Mach-O CPU type is unsupported")


def write_zip(path: Path, content: bytes) -> None:
    info = zipfile.ZipInfo(MEMBER, date_time=FIXED_ZIP_TIME)
    info.create_system = 3
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (stat.S_IFREG | 0o755) << 16
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.writestr(info, content)


def strict_zip_binary(path: Path) -> bytes:
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) != 1:
                raise MacOSSigningError("macOS submission member count changed")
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
                raise MacOSSigningError("macOS submission ZIP metadata is outside policy")
            return archive.read(member)
    except MacOSSigningError:
        raise
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise MacOSSigningError("macOS submission ZIP is invalid") from error


def prepare(candidate: Path, output: Path) -> None:
    version, commit, subjects = POLICY.load_request(candidate)
    if output.exists():
        raise MacOSSigningError("macOS signing work directory already exists")
    subject_index = {str(subject["name"]): subject for subject in subjects}
    temporary = Path(tempfile.mkdtemp(prefix="macos-signing-", dir=output.parent.resolve()))
    platforms = []
    try:
        for architecture in ARCHITECTURES:
            name = f"machlet_{version}_darwin_{architecture}.tar.gz"
            subject = subject_index.get(name)
            if subject is None:
                raise MacOSSigningError("macOS archive is absent from the signing request")
            executable = strict_tar_binary(candidate / name)
            if macho_architecture(executable) != architecture:
                raise MacOSSigningError("Mach-O architecture conflicts with its archive")
            platform_directory = temporary / architecture
            platform_directory.mkdir()
            executable_path = platform_directory / MEMBER
            executable_path.write_bytes(executable)
            executable_path.chmod(0o755)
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
        (temporary / "macos-signing-state.json").write_bytes(POLICY.canonical_json(state))
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def load_state(work: Path) -> dict[str, object]:
    try:
        content = (work / "macos-signing-state.json").read_bytes()
        state = json.loads(content.decode())
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise MacOSSigningError("macOS signing state is invalid") from error
    if (
        not isinstance(state, dict)
        or content != POLICY.canonical_json(state)
        or set(state) != {"platforms", "product", "release", "schema_version"}
        or state.get("schema_version") != 1
        or state.get("product") != "machlet"
        or not isinstance(state.get("platforms"), list)
        or len(state["platforms"]) != 2
        or not isinstance(state.get("release"), dict)
    ):
        raise MacOSSigningError("macOS signing state fields changed")
    return state


def package_submissions(work: Path) -> None:
    state = load_state(work)
    submissions = work / "submissions"
    if submissions.exists():
        raise MacOSSigningError("macOS notary submissions already exist")
    submissions.mkdir()
    try:
        for index, architecture in enumerate(ARCHITECTURES):
            platform = state["platforms"][index]
            if not isinstance(platform, dict) or platform.get("architecture") != architecture:
                raise MacOSSigningError("macOS signing platform order changed")
            executable = (work / architecture / MEMBER).read_bytes()
            if macho_architecture(executable) != architecture:
                raise MacOSSigningError("signed Mach-O architecture changed")
            if sha256(executable) == platform.get("unsigned_executable_sha256"):
                raise MacOSSigningError("macOS executable was not changed by signing")
            write_zip(
                submissions / f"machlet_{state['release']['id']}_darwin_{architecture}.zip",
                executable,
            )
    except Exception:
        shutil.rmtree(submissions, ignore_errors=True)
        raise


def record(
    work: Path,
    architecture: str,
    notary_result: Path,
    codesign_details: Path,
    certificate: Path,
    signing_identity: str,
    team_id: str,
) -> None:
    if architecture not in ARCHITECTURES:
        raise MacOSSigningError("macOS evidence architecture is unsupported")
    try:
        result = json.loads(notary_result.read_text(encoding="utf-8"))
        details = codesign_details.read_text(encoding="utf-8")
        certificate_content = certificate.read_bytes()
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise MacOSSigningError("macOS native verification evidence is invalid") from error
    submission_id = result.get("id") if isinstance(result, dict) else None
    if result.get("status") != "Accepted" or not isinstance(submission_id, str) or not SUBMISSION_PATTERN.fullmatch(submission_id):
        raise MacOSSigningError("Apple notarization was not accepted")
    if (
        not signing_identity
        or not team_id
        or f"Authority={signing_identity}" not in details
        or f"TeamIdentifier={team_id}" not in details
    ):
        raise MacOSSigningError("codesign identity or team evidence does not match")
    timestamp = next(
        (line.split("=", 1)[1].strip() for line in details.splitlines() if line.startswith("Timestamp=")),
        "",
    )
    if not timestamp or not certificate_content:
        raise MacOSSigningError("secure timestamp or signing certificate is missing")
    evidence = {
        "architecture": architecture,
        "certificate_sha256": sha256(certificate_content),
        "codesign_valid": True,
        "gatekeeper_accepted": True,
        "notary_status": "Accepted",
        "notary_submission_id": submission_id.lower(),
        "schema_version": 1,
        "secure_timestamp": timestamp,
        "signing_identity": signing_identity,
        "team_id": team_id,
    }
    path = work / architecture / "verification.json"
    try:
        with path.open("xb") as output:
            output.write(POLICY.canonical_json(evidence))
    except FileExistsError as error:
        raise MacOSSigningError("macOS native evidence already exists") from error


def finalize(work: Path, output: Path, run_url: str, now: dt.datetime | None = None) -> None:
    if not RUN_URL_PATTERN.fullmatch(run_url):
        raise MacOSSigningError("public macOS signing run URL is invalid")
    if output.exists():
        raise MacOSSigningError("macOS signing output already exists")
    state = load_state(work)
    current = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if current.tzinfo != dt.timezone.utc:
        raise MacOSSigningError("macOS signing evidence time must use UTC")
    temporary = Path(tempfile.mkdtemp(prefix="macos-signed-", dir=output.parent.resolve()))
    evidence_platforms = []
    try:
        for index, architecture in enumerate(ARCHITECTURES):
            platform = state["platforms"][index]
            verification_path = work / architecture / "verification.json"
            try:
                verification = json.loads(verification_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as error:
                raise MacOSSigningError("macOS verification record is invalid") from error
            required = {
                "architecture",
                "certificate_sha256",
                "codesign_valid",
                "gatekeeper_accepted",
                "notary_status",
                "notary_submission_id",
                "schema_version",
                "secure_timestamp",
                "signing_identity",
                "team_id",
            }
            if (
                not isinstance(verification, dict)
                or set(verification) != required
                or verification.get("architecture") != architecture
                or verification.get("schema_version") != 1
                or verification.get("codesign_valid") is not True
                or verification.get("gatekeeper_accepted") is not True
                or verification.get("notary_status") != "Accepted"
            ):
                raise MacOSSigningError("macOS native verification did not pass")
            if (
                not isinstance(verification.get("certificate_sha256"), str)
                or not POLICY.SHA256_PATTERN.fullmatch(verification["certificate_sha256"])
                or not isinstance(verification.get("notary_submission_id"), str)
                or not SUBMISSION_PATTERN.fullmatch(verification["notary_submission_id"])
                or any(
                    not isinstance(verification.get(field), str)
                    or not verification[field].strip()
                    or len(verification[field]) > 1024
                    for field in ("secure_timestamp", "signing_identity", "team_id")
                )
            ):
                raise MacOSSigningError("macOS certificate or notary metadata is invalid")
            submission = work / "submissions" / f"machlet_{state['release']['id']}_darwin_{architecture}.zip"
            if not submission.is_file() or submission.is_symlink():
                raise MacOSSigningError("accepted macOS notary submission is unavailable")
            destination = temporary / submission.name
            shutil.copyfile(submission, destination)
            executable = (work / architecture / MEMBER).read_bytes()
            if strict_zip_binary(destination) != executable:
                raise MacOSSigningError("accepted ZIP no longer contains the verified executable")
            evidence_platforms.append(
                {
                    "accepted_notary_submission": {
                        "name": destination.name,
                        "sha256": POLICY.file_sha256(destination),
                        "size": destination.stat().st_size,
                    },
                    "architecture": architecture,
                    "certificate_sha256": verification["certificate_sha256"],
                    "notary_status": verification["notary_status"],
                    "notary_submission_id": verification["notary_submission_id"],
                    "secure_timestamp": verification["secure_timestamp"],
                    "signed_executable_sha256": sha256(executable),
                    "signed_executable_size": len(executable),
                    "signing_identity": verification["signing_identity"],
                    "team_id": verification["team_id"],
                    "unsigned_archive": platform["archive"],
                    "unsigned_executable_sha256": platform["unsigned_executable_sha256"],
                    "unsigned_executable_size": platform["unsigned_executable_size"],
                }
            )
        evidence = {
            "platforms": evidence_platforms,
            "product": "machlet",
            "release": state["release"],
            "runner_environment": "github-hosted",
            "schema_version": 1,
            "verified_at": current.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "workflow_identity": WORKFLOW_IDENTITY,
            "workflow_run_url": run_url,
        }
        (temporary / "macos-signing-evidence.json").write_bytes(POLICY.canonical_json(evidence))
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
    package_parser = subparsers.add_parser("package-submissions")
    package_parser.add_argument("--work", required=True, type=Path)
    record_parser = subparsers.add_parser("record")
    record_parser.add_argument("--work", required=True, type=Path)
    record_parser.add_argument("--architecture", required=True, choices=ARCHITECTURES)
    record_parser.add_argument("--notary-result", required=True, type=Path)
    record_parser.add_argument("--codesign-details", required=True, type=Path)
    record_parser.add_argument("--certificate", required=True, type=Path)
    record_parser.add_argument("--signing-identity", required=True)
    record_parser.add_argument("--team-id", required=True)
    finalize_parser = subparsers.add_parser("finalize")
    finalize_parser.add_argument("--work", required=True, type=Path)
    finalize_parser.add_argument("--output", required=True, type=Path)
    finalize_parser.add_argument("--run-url", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.candidate, args.output)
        elif args.command == "package-submissions":
            package_submissions(args.work)
        elif args.command == "record":
            record(
                args.work,
                args.architecture,
                args.notary_result,
                args.codesign_details,
                args.certificate,
                args.signing_identity,
                args.team_id,
            )
        else:
            finalize(args.work, args.output, args.run_url)
    except (OSError, MacOSSigningError, POLICY.ProvenanceError) as error:
        print(f"macOS signing: {error}", file=sys.stderr)
        return 1
    print(f"macOS signing {args.command} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
