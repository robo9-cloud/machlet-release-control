#!/usr/bin/env python3
"""Assemble native-signed outputs into the exact final signing candidate."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


POLICY = load_module("final_candidate_policy", ROOT / "scripts" / "sign-provenance.py")
WINDOWS = load_module("final_candidate_windows", ROOT / "scripts" / "windows-signing.py")
MACOS = load_module("final_candidate_macos", ROOT / "scripts" / "macos-signing.py")
UPDATE = load_module(
    "final_candidate_update", ROOT / "scripts" / "release" / "validate-update-manifest.py"
)


class AssemblyError(ValueError):
    """Native signing outputs conflict with the immutable raw candidate."""


RELEASE_METADATA_FIELDS = (
    "base_url",
    "channel",
    "homepage_url",
    "linux_minimum",
    "macos_minimum",
    "published_at",
    "support_url",
    "terms_url",
    "terms_version",
    "windows_minimum",
)


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def file_sha256(path: Path) -> str:
    return POLICY.file_sha256(path)


def read_json(path: Path, description: str) -> Mapping[str, object]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AssemblyError(f"{description} is invalid") from error
    if not isinstance(document, dict):
        raise AssemblyError(f"{description} must be an object")
    return document


def parse_release_metadata(value: str) -> dict[str, str]:
    try:
        document = json.loads(value)
    except json.JSONDecodeError as error:
        raise AssemblyError("release metadata is not valid JSON") from error
    if not isinstance(document, dict) or set(document) != set(RELEASE_METADATA_FIELDS):
        raise AssemblyError("release metadata must contain the exact supported fields")
    if any(not isinstance(document[field], str) or not document[field].strip() for field in RELEASE_METADATA_FIELDS):
        raise AssemblyError("release metadata fields must be non-empty strings")
    if document["channel"] not in {"preview", "stable"}:
        raise AssemblyError("release metadata channel is invalid")
    return {field: str(document[field]) for field in RELEASE_METADATA_FIELDS}


def native_index(
    directory: Path,
    filename: str,
    version: str,
    commit: str,
    archive_field: str,
) -> dict[str, Mapping[str, object]]:
    evidence = read_json(directory / filename, filename)
    if (
        evidence.get("schema_version") != 1
        or evidence.get("product") != "machlet"
        or evidence.get("runner_environment") != "github-hosted"
        or evidence.get("release") != {"commit": commit, "id": version}
        or not isinstance(evidence.get("platforms"), list)
        or len(evidence["platforms"]) != 2
    ):
        raise AssemblyError(f"{filename} identity or platform set is invalid")
    result: dict[str, Mapping[str, object]] = {}
    for raw in evidence["platforms"]:
        if not isinstance(raw, dict):
            raise AssemblyError(f"{filename} platform evidence is invalid")
        architecture = raw.get("architecture")
        archive = raw.get(archive_field)
        if architecture not in {"amd64", "arm64"} or not isinstance(archive, dict):
            raise AssemblyError(f"{filename} platform identity is invalid")
        name, digest, size = archive.get("name"), archive.get("sha256"), archive.get("size")
        path = directory / str(name)
        if (
            architecture in result
            or not isinstance(name, str)
            or not isinstance(digest, str)
            or not POLICY.SHA256_PATTERN.fullmatch(digest)
            or not isinstance(size, int)
            or not path.is_file()
            or path.is_symlink()
            or path.stat().st_size != size
            or file_sha256(path) != digest
        ):
            raise AssemblyError(f"{filename} signed archive conflicts")
        result[str(architecture)] = raw
    if set(result) != {"amd64", "arm64"}:
        raise AssemblyError(f"{filename} architectures are incomplete")
    return result


def update_sbom(source: Path, destination: Path, binary_digest: str) -> None:
    document = read_json(source, "platform SBOM")
    metadata = document.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict) or not isinstance(document.get("components"), list):
        raise AssemblyError("platform SBOM structure is invalid")
    component["hashes"] = [{"alg": "SHA-256", "content": binary_digest}]
    destination.write_bytes(canonical_json(document))


def artifact(path: Path, media_type: str) -> dict[str, object]:
    return {
        "media_type": media_type,
        "name": path.name,
        "sha256": file_sha256(path),
        "size": path.stat().st_size,
    }


def assemble(
    raw: Path,
    windows: Path,
    macos: Path,
    output: Path,
    version: str,
    commit: str,
    channel: str,
    base_url: str,
    terms_url: str,
    terms_version: str,
    homepage_url: str,
    support_url: str,
    published_at: str,
    linux_minimum: str,
    macos_minimum: str,
    windows_minimum: str,
    allow_placeholders: bool = False,
) -> None:
    request_version, request_commit, raw_subjects = POLICY.load_request(raw)
    if (request_version, request_commit) != (version, commit):
        raise AssemblyError("raw candidate identity does not match the request")
    if output.exists():
        raise AssemblyError("final candidate output already exists")
    if channel not in {"preview", "stable"}:
        raise AssemblyError("release channel is invalid")
    try:
        parsed_time = dt.datetime.fromisoformat(published_at.removesuffix("Z") + "+00:00")
    except ValueError as error:
        raise AssemblyError("publication timestamp is invalid") from error
    if not published_at.endswith("Z") or parsed_time.tzinfo != dt.timezone.utc or parsed_time.microsecond:
        raise AssemblyError("publication timestamp must use whole UTC seconds")
    base_url = base_url.rstrip("/")
    immutable_base = f"{base_url}/releases/{version}"
    raw_index = {str(item["name"]): item for item in raw_subjects}
    windows_index = native_index(
        windows,
        "windows-signing-evidence.json",
        version,
        commit,
        "signed_archive",
    )
    macos_index = native_index(
        macos,
        "macos-signing-evidence.json",
        version,
        commit,
        "accepted_notary_submission",
    )

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="final-candidate-", dir=output.parent.resolve()))
    candidate = temporary / "candidate"
    publication_input = temporary / "publication-input"
    candidate.mkdir()
    publication_input.mkdir()
    try:
        archives: dict[tuple[str, str], Path] = {}
        sboms: dict[tuple[str, str], Path] = {}
        native_proofs: dict[tuple[str, str], tuple[Path, str, str]] = {}
        for operating_system in ("darwin", "linux", "windows"):
            for architecture in ("amd64", "arm64"):
                platform_name = f"{operating_system}_{architecture}"
                if operating_system == "linux":
                    archive_name = f"machlet_{version}_{platform_name}.tar.gz"
                    source_archive = raw / archive_name
                    binary = MACOS.strict_tar_binary(source_archive)
                elif operating_system == "windows":
                    archive_name = f"machlet_{version}_{platform_name}.zip"
                    source_archive = windows / archive_name
                    binary = WINDOWS.strict_zip_binary(source_archive)
                    proof_name = f"machlet_{version}_{platform_name}.authenticode.json"
                    proof = publication_input / proof_name
                    proof.write_bytes(canonical_json(windows_index[architecture]))
                    certificate = windows_index[architecture].get("certificate")
                    if not isinstance(certificate, dict):
                        raise AssemblyError("Windows certificate evidence is invalid")
                    native_proofs[(operating_system, architecture)] = (
                        proof,
                        str(certificate.get("issuer", "")),
                        str(certificate.get("subject", "")),
                    )
                else:
                    archive_name = f"machlet_{version}_{platform_name}.zip"
                    source_archive = macos / archive_name
                    binary = MACOS.strict_zip_binary(source_archive)
                    proof_name = f"machlet_{version}_{platform_name}.notarization.json"
                    proof = publication_input / proof_name
                    proof.write_bytes(canonical_json(macos_index[architecture]))
                    native_proofs[(operating_system, architecture)] = (
                        proof,
                        "Apple notary service",
                        str(macos_index[architecture].get("signing_identity", "")),
                    )
                destination_archive = publication_input / archive_name
                shutil.copyfile(source_archive, destination_archive)
                archives[(operating_system, architecture)] = destination_archive
                sbom_name = f"machlet_{version}_{platform_name}.cdx.json"
                sbom = publication_input / sbom_name
                update_sbom(raw / sbom_name, sbom, hashlib.sha256(binary).hexdigest())
                sboms[(operating_system, architecture)] = sbom

        for name in (
            "THIRD-PARTY-NOTICES.txt",
            "install.sh",
            "install.ps1",
            "uninstall.sh",
            "uninstall.ps1",
        ):
            shutil.copyfile(raw / name, publication_input / name)

        manifest_assets = []
        for (operating_system, architecture), path in archives.items():
            manifest_assets.append(
                {
                    "kind": "archive",
                    "name": path.name,
                    "platform": f"{operating_system}/{architecture}",
                    "sha256": file_sha256(path),
                    "size": path.stat().st_size,
                }
            )
        for (operating_system, architecture), path in sboms.items():
            manifest_assets.append(
                {
                    "kind": "sbom",
                    "name": path.name,
                    "platform": f"{operating_system}/{architecture}",
                    "sha256": file_sha256(path),
                    "size": path.stat().st_size,
                }
            )
        for name in ("THIRD-PARTY-NOTICES.txt", "install.sh", "install.ps1", "uninstall.sh", "uninstall.ps1"):
            path = publication_input / name
            manifest_assets.append(
                {
                    "kind": "notices" if name == "THIRD-PARTY-NOTICES.txt" else "installer",
                    "name": name,
                    "sha256": file_sha256(path),
                    "size": path.stat().st_size,
                }
            )
        manifest_assets.sort(key=lambda item: str(item["name"]))
        release_manifest = publication_input / "release-manifest.json"
        release_manifest.write_bytes(
            canonical_json(
                {
                    "assets": manifest_assets,
                    "commit": commit,
                    "product": "machlet",
                    "schema_version": 1,
                    "version": version,
                }
            )
        )
        checksummed = [publication_input / str(item["name"]) for item in manifest_assets]
        checksummed.append(release_manifest)
        checksummed.sort(key=lambda path: path.name)
        (publication_input / "SHA256SUMS").write_text(
            "".join(f"{file_sha256(path)}  {path.name}\n" for path in checksummed),
            encoding="ascii",
        )

        notices = publication_input / "THIRD-PARTY-NOTICES.txt"
        platforms = []
        minimum_versions = {
            "linux": linux_minimum,
            "darwin": macos_minimum,
            "windows": windows_minimum,
        }
        minimum_names = {"linux": "Linux", "darwin": "macOS", "windows": "Windows"}
        for operating_system in ("darwin", "linux", "windows"):
            for architecture in ("amd64", "arm64"):
                archive = archives[(operating_system, architecture)]
                sbom = sboms[(operating_system, architecture)]
                signatures = [
                    {
                        "identity": POLICY.IDENTITY,
                        "issuer": POLICY.ISSUER,
                        "scheme": "sigstore-keyless-v1",
                        "url": f"{immutable_base}/{archive.name}.sigstore.json",
                    }
                ]
                native = native_proofs.get((operating_system, architecture))
                if native is not None:
                    proof, issuer, identity = native
                    if not issuer or not identity:
                        raise AssemblyError("native signer identity is incomplete")
                    signatures.append(
                        {
                            "identity": identity,
                            "issuer": issuer,
                            "scheme": "authenticode-v1" if operating_system == "windows" else "apple-notarization-v1",
                            "url": f"{immutable_base}/{proof.name}",
                        }
                    )
                archive_format = "zip" if operating_system in {"darwin", "windows"} else "tar.gz"
                platforms.append(
                    {
                        "arch": architecture,
                        "archive": {
                            **artifact(archive, "application/zip" if archive_format == "zip" else "application/gzip"),
                            "format": archive_format,
                            "url": f"{immutable_base}/{archive.name}",
                        },
                        "minimum_os": {"name": minimum_names[operating_system], "version": minimum_versions[operating_system]},
                        "notices": {
                            **artifact(notices, "text/plain; charset=utf-8"),
                            "url": f"{immutable_base}/{notices.name}",
                        },
                        "os": operating_system,
                        "sbom": {
                            **artifact(sbom, "application/json"),
                            "url": f"{immutable_base}/{sbom.name}",
                        },
                        "signatures": signatures,
                        "support_tier": "tier-1" if operating_system == "windows" and architecture == "amd64" else "preview",
                    }
                )
                for reference in (platforms[-1]["archive"], platforms[-1]["sbom"], platforms[-1]["notices"]):
                    reference.pop("name", None)

        update_manifest = {
            "binary_terms": {"url": terms_url, "version": terms_version},
            "channel": channel,
            "manifest_verification": {
                "bundle_url": f"{immutable_base}/update-manifest.json.sigstore.json",
                "identity": POLICY.IDENTITY,
                "issuer": POLICY.ISSUER,
                "scheme": "sigstore-keyless-v1",
            },
            "platforms": platforms,
            "product": "machlet",
            "product_metadata": {"homepage_url": homepage_url, "support_url": support_url},
            "release": {
                "commit": commit,
                "id": version,
                "immutable_base_url": immutable_base,
                "published_at": published_at,
            },
            "schema_version": 1,
        }
        UPDATE.validate_manifest(update_manifest, "producer", allow_placeholders)
        update_path = publication_input / "update-manifest.json"
        update_path.write_bytes(canonical_json(update_manifest))

        final_subjects = POLICY.expected_subjects(version, final=True)
        request_subjects = []
        for name, media_type in sorted(final_subjects.items()):
            source = publication_input / name
            destination = candidate / name
            shutil.copyfile(source, destination)
            request_subjects.append(artifact(destination, media_type))
        request = {
            "product": "machlet",
            "release": {"commit": commit, "id": version},
            "schema_version": 1,
            "subjects": request_subjects,
        }
        (candidate / "signing-request.json").write_bytes(POLICY.canonical_json(request))
        POLICY.load_request(candidate, final=True)
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-candidate", required=True, type=Path)
    parser.add_argument("--windows-signed", required=True, type=Path)
    parser.add_argument("--macos-signed", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument(
        "--metadata-json",
        required=True,
        help="Exact publication metadata JSON object; unknown fields fail closed",
    )
    parser.add_argument("--allow-placeholder-urls", action="store_true")
    args = parser.parse_args()
    try:
        metadata = parse_release_metadata(args.metadata_json)
        assemble(
            args.raw_candidate,
            args.windows_signed,
            args.macos_signed,
            args.output,
            args.release_id,
            args.commit,
            metadata["channel"],
            metadata["base_url"],
            metadata["terms_url"],
            metadata["terms_version"],
            metadata["homepage_url"],
            metadata["support_url"],
            metadata["published_at"],
            metadata["linux_minimum"],
            metadata["macos_minimum"],
            metadata["windows_minimum"],
            args.allow_placeholder_urls,
        )
    except (
        AssemblyError,
        POLICY.ProvenanceError,
        WINDOWS.WindowsSigningError,
        MACOS.MacOSSigningError,
        UPDATE.ManifestError,
        OSError,
    ) as error:
        print(f"final candidate assembly: {error}", file=sys.stderr)
        return 1
    print(f"final signing candidate assembled: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
