#!/usr/bin/env python3
"""Safely extract a Machlet release candidate without executing its content."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath


SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAXIMUM_FILES = 512
MAXIMUM_MEMBER_BYTES = 2 * 1024 * 1024 * 1024
MAXIMUM_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
ALLOWED_ROOTS = {"publication", "evidence"}
FORBIDDEN_SUFFIXES = {
    ".go", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".java", ".cs",
    ".ts", ".tsx", ".jsx",
}
FORBIDDEN_NAMES = {".git", "go.mod", "go.sum", "package-lock.json", "cmd", "internal"}
PROMOTION_GATES = {
    "binary-terms",
    "release-audit",
    "dependency-compliance",
    "disclosure-audit",
    "native-linux-amd64",
    "native-linux-arm64",
    "native-windows-amd64",
    "native-windows-arm64",
    "native-darwin-amd64",
    "native-darwin-arm64",
    "authenticode-windows-amd64",
    "authenticode-windows-arm64",
    "notarization-darwin-amd64",
    "notarization-darwin-arm64",
    "sigstore-provenance",
    "public-docs",
    "preview-anonymous-downloads",
}


class CandidateError(ValueError):
    """A sanitized candidate-ingestion failure."""


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as source:
            while chunk := source.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise CandidateError("candidate archive cannot be read") from error
    return digest.hexdigest()


def safe_parts(name: str, allowed_roots: set[str] | frozenset[str] = ALLOWED_ROOTS) -> tuple[str, ...]:
    if "\\" in name or "\x00" in name:
        raise CandidateError("candidate contains an unsafe path")
    path = PurePosixPath(name)
    parts = tuple(part for part in path.parts if part not in {"", "."})
    if path.is_absolute() or not parts or ".." in parts or parts[0] not in allowed_roots:
        raise CandidateError("candidate contains an unsafe or unexpected path")
    if any(part in FORBIDDEN_NAMES for part in parts):
        raise CandidateError("candidate contains a forbidden source path")
    if Path(parts[-1]).suffix.lower() in FORBIDDEN_SUFFIXES:
        raise CandidateError("candidate contains a forbidden source filename")
    return parts


def destination_path(root: Path, parts: tuple[str, ...]) -> Path:
    destination = root.joinpath(*parts)
    try:
        destination.resolve().relative_to(root.resolve())
    except (OSError, ValueError) as error:
        raise CandidateError("candidate path escapes the extraction root") from error
    return destination


def validate_size(size: int, total: int) -> int:
    if not 0 <= size <= MAXIMUM_MEMBER_BYTES:
        raise CandidateError("candidate member size exceeds policy")
    total += size
    if total > MAXIMUM_TOTAL_BYTES:
        raise CandidateError("candidate expanded size exceeds policy")
    return total


def extract_tar(
    archive: Path,
    root: Path,
    allowed_roots: set[str] | frozenset[str] = ALLOWED_ROOTS,
) -> None:
    count = 0
    total = 0
    try:
        handle = tarfile.open(archive, mode="r:*")
    except (OSError, tarfile.TarError) as error:
        raise CandidateError("candidate tar archive is invalid") from error
    with handle:
        for member in handle:
            count += 1
            if count > MAXIMUM_FILES:
                raise CandidateError("candidate file count exceeds policy")
            parts = safe_parts(member.name, allowed_roots)
            destination = destination_path(root, parts)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile() or member.issym() or member.islnk():
                raise CandidateError("candidate contains a link or special file")
            total = validate_size(member.size, total)
            destination.parent.mkdir(parents=True, exist_ok=True)
            source = handle.extractfile(member)
            if source is None:
                raise CandidateError("candidate member cannot be read")
            with source, destination.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)


def extract_zip(
    archive: Path,
    root: Path,
    allowed_roots: set[str] | frozenset[str] = ALLOWED_ROOTS,
) -> None:
    count = 0
    total = 0
    try:
        handle = zipfile.ZipFile(archive)
    except (OSError, zipfile.BadZipFile) as error:
        raise CandidateError("candidate ZIP archive is invalid") from error
    with handle:
        for member in handle.infolist():
            count += 1
            if count > MAXIMUM_FILES:
                raise CandidateError("candidate file count exceeds policy")
            parts = safe_parts(member.filename, allowed_roots)
            destination = destination_path(root, parts)
            mode = member.external_attr >> 16
            file_type = stat.S_IFMT(mode)
            if file_type == stat.S_IFLNK:
                raise CandidateError("candidate contains a symbolic link")
            if member.is_dir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if file_type not in {0, stat.S_IFREG}:
                raise CandidateError("candidate contains a special file")
            total = validate_size(member.file_size, total)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with handle.open(member) as source, destination.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)


def scan_disclosures(root: Path) -> None:
    markers = (
        "github.com/robo9-cloud/" + "go-vm-cli",
        "C:" + "\\Users\\",
        "/mnt/c/" + "Users/",
        "BEGIN " + "PRIVATE KEY",
        "gh" + "p_",
        "github" + "_pat_",
    )
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size > 4 * 1024 * 1024:
            continue
        try:
            contents = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        if any(marker in contents for marker in markers):
            raise CandidateError(f"candidate disclosure scan failed for {path.name!r}")


def ingest_roots(
    archive: Path,
    expected_sha256: str,
    output: Path,
    allowed_roots: set[str] | frozenset[str],
    required_files: set[str] | frozenset[str],
) -> None:
    if not SHA256_PATTERN.fullmatch(expected_sha256):
        raise CandidateError("candidate SHA-256 is invalid")
    try:
        archive = archive.resolve(strict=True)
    except OSError as error:
        raise CandidateError("candidate archive is unavailable") from error
    if not archive.is_file() or archive.is_symlink():
        raise CandidateError("candidate archive must be a regular file")
    if file_sha256(archive) != expected_sha256:
        raise CandidateError("candidate archive SHA-256 does not match")
    if output.exists():
        raise CandidateError("candidate output directory already exists")
    output_parent = output.parent.resolve()
    output_parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="candidate-", dir=output_parent))
    try:
        if tarfile.is_tarfile(archive):
            extract_tar(archive, temporary, allowed_roots)
        elif zipfile.is_zipfile(archive):
            extract_zip(archive, temporary, allowed_roots)
        else:
            raise CandidateError("candidate archive format is unsupported")
        if {path.name for path in temporary.iterdir()} != set(allowed_roots):
            raise CandidateError("candidate roots do not match policy")
        for required in sorted(required_files):
            required_path = temporary.joinpath(*PurePosixPath(required).parts)
            if not required_path.is_file() or required_path.is_symlink():
                raise CandidateError(f"candidate required file is missing: {required}")
        scan_disclosures(temporary)
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def ingest(archive: Path, expected_sha256: str, output: Path) -> None:
    ingest_roots(
        archive,
        expected_sha256,
        output,
        ALLOWED_ROOTS,
        frozenset(
            {"publication/publication-manifest.json"}
            | {f"evidence/gate-{name}.json" for name in PROMOTION_GATES}
        ),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        ingest(args.archive, args.sha256, args.output)
    except (CandidateError, OSError) as error:
        print(f"candidate ingestion: {error}", file=sys.stderr)
        return 1
    print(f"candidate ingestion passed: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
