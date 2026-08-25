#!/usr/bin/env python3
"""Execute one final Machlet archive on its matching fresh hosted runner."""

from __future__ import annotations

import argparse
import importlib.util
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PUBLISHER = load_module(
    "qualify_platform_publisher", ROOT / "scripts" / "release" / "publish-distribution.py"
)
EVIDENCE = load_module(
    "qualify_platform_evidence", ROOT / "scripts" / "release" / "promotion-evidence.py"
)
GATES = load_module("qualify_platform_gates", ROOT / "scripts" / "release-gate.py")


class QualificationError(ValueError):
    """The archive or native smoke result is not suitable for promotion."""


def native_platform() -> tuple[str, str]:
    os_name = "windows" if sys.platform == "win32" else "darwin" if sys.platform == "darwin" else "linux"
    machine = platform.machine().lower()
    architecture = {
        "amd64": "amd64",
        "x86_64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }.get(machine)
    if architecture is None:
        raise QualificationError("host architecture is unsupported")
    return os_name, architecture


def extract_binary(archive: Path, operating_system: str, output: Path) -> Path:
    expected_member = "machlet.exe" if operating_system == "windows" else "machlet"
    destination = output / expected_member
    try:
        output.mkdir(parents=True)
        if operating_system == "linux":
            with tarfile.open(archive, "r:gz") as handle:
                members = handle.getmembers()
                if len(members) != 1:
                    raise QualificationError("release archive member count changed")
                member = members[0]
                if (
                    member.name != expected_member
                    or not member.isfile()
                    or member.issym()
                    or member.islnk()
                    or member.isdev()
                ):
                    raise QualificationError("release archive member is outside policy")
                source = handle.extractfile(member)
                if source is None:
                    raise QualificationError("release archive member cannot be read")
                with source, destination.open("xb") as target:
                    shutil.copyfileobj(source, target)
        else:
            with zipfile.ZipFile(archive) as handle:
                members = handle.infolist()
                if len(members) != 1:
                    raise QualificationError("release archive member count changed")
                member = members[0]
                mode = member.external_attr >> 16
                if (
                    member.filename != expected_member
                    or member.is_dir()
                    or member.flag_bits & 0x1
                    or stat.S_IFMT(mode) not in {0, stat.S_IFREG}
                ):
                    raise QualificationError("release ZIP member is outside policy")
                with handle.open(member) as source, destination.open("xb") as target:
                    shutil.copyfileobj(source, target)
    except QualificationError:
        raise
    except (OSError, tarfile.TarError, zipfile.BadZipFile, RuntimeError) as error:
        raise QualificationError("release archive cannot be extracted") from error
    if not destination.is_file() or destination.stat().st_size < 1:
        raise QualificationError("release executable is empty")
    if operating_system != "windows":
        destination.chmod(0o755)
    return destination


def run_binary(binary: Path, version: str) -> None:
    commands = ([str(binary), "version", "--output", "json"], [str(binary), "--help"])
    for index, command in enumerate(commands):
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
                env={**os.environ, "NO_COLOR": "1"},
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise QualificationError("release executable could not be started") from error
        if completed.returncode != 0:
            raise QualificationError("release executable smoke command failed")
        output = completed.stdout + completed.stderr
        if index == 0 and version not in output:
            raise QualificationError("release executable reported another version")
        if index == 1 and "machlet" not in output.lower():
            raise QualificationError("release executable help output is invalid")


def qualify(
    publication_directory: Path,
    output: Path,
    version: str,
    commit: str,
    operating_system: str,
    architecture: str,
    run_url: str,
) -> None:
    if native_platform() != (operating_system, architecture):
        raise QualificationError("requested platform does not match the hosted runner")
    publication = PUBLISHER.load_publication(publication_directory)
    if publication.version != version or publication.commit != commit:
        raise QualificationError("publication identity does not match the request")
    platform_name = f"{operating_system}_{architecture}"
    archive_name = EVIDENCE.expected_archive_name(version, platform_name)
    archive = next(
        (artifact.path for artifact in publication.artifacts if artifact.name == archive_name),
        None,
    )
    if archive is None:
        raise QualificationError("platform archive is absent from the publication")
    if output.exists():
        raise QualificationError("qualification output already exists")
    with tempfile.TemporaryDirectory(prefix="machlet-native-") as temporary:
        binary = extract_binary(archive, operating_system, Path(temporary) / "extracted")
        run_binary(binary, version)
    output.mkdir(parents=True)
    gate_name = f"native-{operating_system}-{architecture}"
    gate = GATES.build(
        gate_name,
        version,
        commit,
        run_url,
        [archive, publication.manifest_path],
    )
    (output / f"gate-{gate_name}.json").write_bytes(GATES.canonical_json(gate))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-directory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--os", required=True, choices=("linux", "darwin", "windows"))
    parser.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    parser.add_argument("--run-url", required=True)
    args = parser.parse_args()
    try:
        qualify(
            args.publication_directory,
            args.output,
            args.release_id,
            args.commit,
            args.os,
            args.arch,
            args.run_url,
        )
    except (QualificationError, PUBLISHER.PublicationError, GATES.GateError, OSError) as error:
        print(f"platform qualification: {error}", file=sys.stderr)
        return 1
    print(f"platform qualification passed: {args.os}/{args.arch}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
