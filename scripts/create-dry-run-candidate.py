#!/usr/bin/env python3
"""Create a non-executable, synthetic candidate for control-plane rehearsal."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Mapping


VERSION_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
PLATFORMS = (
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
)


def load_module(name: str, filename: str):
    path = Path(__file__).with_name("release") / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PUBLISHER = load_module("dry_run_publisher", "publish-distribution.py")
EVIDENCE = load_module("dry_run_evidence", "promotion-evidence.py")
UPDATE = load_module("dry_run_update", "validate-update-manifest.py")


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def artifact(directory: Path, name: str, content: bytes, media_type: str) -> dict[str, object]:
    (directory / name).write_bytes(content)
    return {
        "name": name,
        "sha256": digest(content),
        "size": len(content),
        "media_type": media_type,
    }


def subject(index: Mapping[str, Mapping[str, object]], name: str) -> dict[str, object]:
    item = index[name]
    return {"name": name, "sha256": item["sha256"], "size": item["size"]}


def create(
    output: Path,
    version: str,
    commit: str,
    base_url: str,
    run_id: int,
    now: dt.datetime,
) -> None:
    if output.exists():
        raise ValueError("output already exists")
    if (
        not VERSION_PATTERN.fullmatch(version)
        or not COMMIT_PATTERN.fullmatch(commit)
        or not version.endswith(commit[:12])
    ):
        raise ValueError("release identity is invalid")
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.path not in {"", "/"}:
        raise ValueError("base URL must be an HTTPS origin")
    base_url = base_url.rstrip("/")
    publication = output / "publication"
    evidence_directory = output / "evidence"
    publication.mkdir(parents=True)
    evidence_directory.mkdir()
    immutable_base = f"{base_url}/releases/{version}"
    published_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    artifacts: dict[str, dict[str, object]] = {}

    def add(name: str, content: bytes, media_type: str) -> dict[str, object]:
        item = artifacts.get(name)
        if item is None:
            item = artifact(publication, name, content, media_type)
            artifacts[name] = item
        return item

    notices = add(
        "THIRD-PARTY-NOTICES.txt",
        b"Synthetic dry-run candidate. Not a Machlet binary release.\n",
        "text/plain; charset=utf-8",
    )
    platforms = []
    for operating_system, architecture in PLATFORMS:
        platform = f"{operating_system}_{architecture}"
        extension = "zip" if operating_system == "windows" else "tar.gz"
        archive_name = f"machlet_{version}_{platform}.{extension}"
        archive_media = "application/zip" if extension == "zip" else "application/gzip"
        archive = add(
            archive_name,
            f"synthetic non-executable archive for {platform}\n".encode(),
            archive_media,
        )
        sbom_name = f"machlet_{version}_{platform}.cdx.json"
        sbom = add(
            sbom_name,
            PUBLISHER.canonical_json(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "serialNumber": f"urn:uuid:00000000-0000-4000-8000-{run_id:012d}",
                    "version": 1,
                    "components": [],
                }
            ),
            "application/json",
        )
        signature_name = archive_name + ".sigstore.json"
        add(signature_name, b'{"synthetic":true}\n', "application/json")
        signatures = [
            {
                "scheme": "sigstore-keyless-v1",
                "url": f"{immutable_base}/{signature_name}",
                "issuer": UPDATE.SIGSTORE_ISSUER,
                "identity": UPDATE.SIGSTORE_IDENTITY,
            }
        ]
        if operating_system == "windows":
            proof_name = f"machlet_{version}_{platform}.authenticode.json"
            add(proof_name, b'{"synthetic":true}\n', "application/json")
            signatures.append(
                {
                    "scheme": "authenticode-v1",
                    "url": f"{immutable_base}/{proof_name}",
                    "issuer": "synthetic dry-run timestamp authority",
                    "identity": "Machlet dry-run",
                }
            )
        elif operating_system == "darwin":
            proof_name = f"machlet_{version}_{platform}.notarization.json"
            add(proof_name, b'{"synthetic":true}\n', "application/json")
            signatures.append(
                {
                    "scheme": "apple-notarization-v1",
                    "url": f"{immutable_base}/{proof_name}",
                    "issuer": "synthetic Apple dry-run service",
                    "identity": "Machlet dry-run",
                }
            )
        platforms.append(
            {
                "os": operating_system,
                "arch": architecture,
                "support_tier": "tier-1" if platform == "windows_amd64" else "preview",
                "minimum_os": {"name": operating_system, "version": "dry-run-only"},
                "archive": {
                    "format": extension,
                    "media_type": archive_media,
                    "url": f"{immutable_base}/{archive_name}",
                    "sha256": archive["sha256"],
                    "size": archive["size"],
                },
                "sbom": {
                    "media_type": "application/json",
                    "url": f"{immutable_base}/{sbom_name}",
                    "sha256": sbom["sha256"],
                    "size": sbom["size"],
                },
                "notices": {
                    "media_type": "text/plain; charset=utf-8",
                    "url": f"{immutable_base}/THIRD-PARTY-NOTICES.txt",
                    "sha256": notices["sha256"],
                    "size": notices["size"],
                },
                "signatures": signatures,
            }
        )

    add(
        "update-manifest.json.sigstore.json",
        b'{"synthetic":true}\n',
        "application/json",
    )
    update_manifest = {
        "schema_version": 1,
        "product": "machlet",
        "channel": "stable",
        "release": {
            "id": version,
            "commit": commit,
            "immutable_base_url": immutable_base,
            "published_at": published_at,
        },
        "binary_terms": {
            "url": f"{base_url}/terms/dry-run-only",
            "version": "dry-run-only",
        },
        "product_metadata": {
            "homepage_url": base_url + "/",
            "support_url": base_url + "/support",
        },
        "platforms": platforms,
        "manifest_verification": {
            "scheme": "sigstore-keyless-v1",
            "bundle_url": f"{immutable_base}/update-manifest.json.sigstore.json",
            "issuer": UPDATE.SIGSTORE_ISSUER,
            "identity": UPDATE.SIGSTORE_IDENTITY,
        },
    }
    update_content = PUBLISHER.canonical_json(update_manifest)
    add("update-manifest.json", update_content, "application/json")
    release_manifest = add(
        "release-manifest.json",
        PUBLISHER.canonical_json(
            {"schema_version": 1, "version": version, "commit": commit, "dry_run": True}
        ),
        "application/json",
    )
    add("release.sigstore.json", b'{"synthetic":true}\n', "application/json")
    add("SHA256SUMS", b"synthetic dry-run checksum list\n", "text/plain; charset=utf-8")
    installer_source = Path(__file__).resolve().parents[1] / "fixtures" / "installers"
    for name in PUBLISHER.REQUIRED_INSTALLERS:
        add(name, (installer_source / name).read_bytes(), "text/plain; charset=utf-8")

    publication_document = {
        "schema_version": 1,
        "product": "machlet",
        "version": version,
        "commit": commit,
        "published_at": published_at,
        "binary_terms": update_manifest["binary_terms"],
        "signing_scheme": "sigstore-keyless-v1",
        "artifacts": sorted(artifacts.values(), key=lambda item: str(item["name"])),
        "gates": {
            name: {"status": "passed", "subject_sha256": release_manifest["sha256"]}
            for name in PUBLISHER.REQUIRED_GATES
        },
    }
    publication_content = PUBLISHER.canonical_json(publication_document)
    (publication / "publication-manifest.json").write_bytes(publication_content)
    subjects = dict(artifacts)
    subjects["publication-manifest.json"] = {
        "sha256": digest(publication_content),
        "size": len(publication_content),
    }

    generated = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    verified = (now - dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gate_references = []
    for index, gate_name in enumerate(sorted(EVIDENCE.REQUIRED_GATES)):
        names = {"publication-manifest.json"}
        platform = EVIDENCE.PLATFORM_GATE_ARCHIVES.get(gate_name)
        if platform:
            names.add(EVIDENCE.expected_archive_name(version, platform))
        if gate_name == "dependency-compliance":
            names.add("THIRD-PARTY-NOTICES.txt")
            names.update(name for name in subjects if name.endswith(".cdx.json"))
        if gate_name in {"sigstore-provenance", "preview-anonymous-downloads"}:
            names.update({"release-manifest.json", "update-manifest.json"})
            names.update(
                EVIDENCE.expected_archive_name(version, f"{os_name}_{arch}")
                for os_name, arch in PLATFORMS
            )
        gate = {
            "schema_version": 1,
            "gate": gate_name,
            "status": "passed",
            "release": {
                "id": version,
                "commit": commit,
                "publication_manifest_sha256": digest(publication_content),
            },
            "verified_at": verified,
            "producer": {
                "workflow_identity": EVIDENCE.workflow_identity(
                    EVIDENCE.GATE_WORKFLOWS[gate_name]
                ),
                "run_url": (
                    "https://github.com/robo9-cloud/"
                    f"machlet-release-control/actions/runs/{run_id + index}"
                ),
                "runner_environment": "github-hosted",
            },
            "subjects": [subject(subjects, name) for name in sorted(names)],
        }
        content = PUBLISHER.canonical_json(gate)
        filename = f"gate-{gate_name}.json"
        (evidence_directory / filename).write_bytes(content)
        gate_references.append(
            {"name": gate_name, "file": filename, "sha256": digest(content), "size": len(content)}
        )
    promotion = {
        "schema_version": 1,
        "product": "machlet",
        "release": {
            "id": version,
            "commit": commit,
            "publication_manifest_sha256": digest(publication_content),
        },
        "binary_terms": update_manifest["binary_terms"],
        "generated_at": generated,
        "expires_at": expires,
        "gates": gate_references,
        "signature": {
            "scheme": "sigstore-keyless-v1",
            "bundle": "promotion-evidence.json.sigstore.json",
            "issuer": EVIDENCE.SIGSTORE_ISSUER,
            "identity": EVIDENCE.PROMOTION_IDENTITY,
        },
    }
    (evidence_directory / "promotion-evidence.json").write_bytes(
        PUBLISHER.canonical_json(promotion)
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--base-url", default="https://downloads.example.com")
    parser.add_argument("--run-id", type=int, default=100000)
    args = parser.parse_args()
    try:
        create(
            args.output,
            args.version,
            args.commit,
            args.base_url,
            args.run_id,
            dt.datetime.now(dt.timezone.utc).replace(microsecond=0),
        )
    except (OSError, ValueError, RuntimeError) as error:
        print(f"dry-run candidate: {error}", file=sys.stderr)
        return 1
    print(f"dry-run candidate created: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
