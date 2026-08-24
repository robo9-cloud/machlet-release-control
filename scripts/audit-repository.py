#!/usr/bin/env python3
"""Fail closed when public release-control contents risk source disclosure."""

from __future__ import annotations

import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ALLOWED_ROOTS = {
    ".github",
    ".gitignore",
    "docs",
    "fixtures",
    "infra",
    "schemas",
    "scripts",
    "trust",
    "LICENSE",
    "README.md",
    "SECURITY.md",
}
FORBIDDEN_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".jsx",
    ".rs",
    ".ts",
    ".tsx",
}
FORBIDDEN_PARTS = {
    "api",
    "cmd",
    "go.mod",
    "go.sum",
    "internal",
    "vendor",
}
FORBIDDEN_MARKERS = (
    "github.com/robo9-cloud/" + "go-vm-cli",
    "C:" + "\\Users\\",
    "/mnt/c/" + "Users/",
    "BEGIN " + "PRIVATE KEY",
    "gh" + "p_",
    "github" + "_pat_",
    "AKIA" + "IOSFODNN7EXAMPLE",
)
SECRET_NAMES = {
    ".env",
    "credentials",
    "id_ed25519",
    "id_rsa",
}


def audit() -> list[str]:
    failures: list[str] = []
    for item in sorted(ROOT.iterdir(), key=lambda path: path.name):
        if item.name == ".git":
            continue
        if item.name not in ALLOWED_ROOTS:
            failures.append(f"unexpected repository root: {item.name}")
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if relative.parts and relative.parts[0] == ".git":
            continue
        if "__pycache__" in relative.parts:
            continue
        if path.is_symlink():
            failures.append(f"symbolic link is forbidden: {relative.as_posix()}")
            continue
        if not path.is_file():
            continue
        lowered_parts = {part.lower() for part in relative.parts}
        if lowered_parts & FORBIDDEN_PARTS:
            failures.append(f"product source path is forbidden: {relative.as_posix()}")
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            failures.append(f"product source type is forbidden: {relative.as_posix()}")
        if path.name.lower() in SECRET_NAMES or path.name.lower().endswith((".pem", ".key")):
            failures.append(f"secret-like file is forbidden: {relative.as_posix()}")
        try:
            if path.stat().st_size > 4 * 1024 * 1024:
                failures.append(f"unexpected large control file: {relative.as_posix()}")
                continue
            contents = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            failures.append(f"binary control file is forbidden: {relative.as_posix()}")
            continue
        except OSError as error:
            failures.append(f"cannot inspect {relative.as_posix()}: {error}")
            continue
        for marker in FORBIDDEN_MARKERS:
            if marker in contents:
                failures.append(f"disclosure marker in {relative.as_posix()}")
                break
        if "http://" in contents and "http://www.apache.org/licenses/" not in contents:
            failures.append(f"unencrypted URL in {relative.as_posix()}")
    return failures


def main() -> int:
    failures = audit()
    if failures:
        for failure in failures:
            print(f"repository audit: {failure}", file=sys.stderr)
        return 1
    print("repository audit passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
