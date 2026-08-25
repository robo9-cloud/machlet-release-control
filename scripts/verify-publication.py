#!/usr/bin/env python3
"""Verify a final publication and emit the non-native promotion gates."""

from __future__ import annotations

import argparse
import importlib.util
import sys
import urllib.error
import urllib.request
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
    "verify_publication_publisher", ROOT / "scripts" / "release" / "publish-distribution.py"
)
GATES = load_module("verify_publication_gates", ROOT / "scripts" / "release-gate.py")


class VerificationError(ValueError):
    """The final publication cannot be promoted."""


def require_url(url: str) -> None:
    PUBLISHER.validate_public_https_url(url, "public documentation URL")
    request = urllib.request.Request(url, headers={"User-Agent": "machlet-release-control/1"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if response.status < 200 or response.status >= 300:
                raise VerificationError("public documentation returned a non-success status")
            response.read(1024 * 1024 + 1)
    except (OSError, urllib.error.URLError) as error:
        raise VerificationError("public documentation is unavailable") from error


def verify(
    publication_directory: Path,
    output: Path,
    version: str,
    commit: str,
    run_url: str,
    check_urls: bool = True,
) -> None:
    if output.exists():
        raise VerificationError("verification output already exists")
    publication = PUBLISHER.load_publication(publication_directory)
    if publication.version != version or publication.commit != commit:
        raise VerificationError("publication identity does not match the request")
    by_name = {artifact.name: artifact.path for artifact in publication.artifacts}
    manifest = publication.manifest_path
    release_manifest = by_name.get("release-manifest.json")
    checksums = by_name.get("SHA256SUMS")
    notices = by_name.get("THIRD-PARTY-NOTICES.txt")
    update_manifest = by_name.get("update-manifest.json")
    if None in {release_manifest, checksums, notices, update_manifest}:
        raise VerificationError("publication is missing a required verification subject")
    sboms = sorted(
        (artifact.path for artifact in publication.artifacts if artifact.name.endswith(".cdx.json")),
        key=lambda path: path.name,
    )
    if len(sboms) != 6:
        raise VerificationError("publication must contain six platform SBOMs")
    if check_urls:
        metadata = PUBLISHER.require_mapping(
            publication.update_manifest.get("product_metadata"), "product metadata"
        )
        for url in (
            publication.terms_url,
            str(metadata.get("homepage_url", "")),
            str(metadata.get("support_url", "")),
        ):
            require_url(url)

    subjects = {
        "binary-terms": [manifest, update_manifest],
        "release-audit": [manifest, release_manifest, checksums],
        "dependency-compliance": [manifest, notices, *sboms],
        "disclosure-audit": [manifest, *(artifact.path for artifact in publication.artifacts)],
        "public-docs": [manifest],
    }
    output.mkdir(parents=True)
    try:
        for name, paths in subjects.items():
            document = GATES.build(name, version, commit, run_url, list(paths))
            (output / f"gate-{name}.json").write_bytes(GATES.canonical_json(document))
    except Exception:
        for path in output.iterdir():
            path.unlink()
        output.rmdir()
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-directory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--skip-public-url-checks", action="store_true")
    args = parser.parse_args()
    try:
        verify(
            args.publication_directory,
            args.output,
            args.release_id,
            args.commit,
            args.run_url,
            not args.skip_public_url_checks,
        )
    except (VerificationError, PUBLISHER.PublicationError, GATES.GateError, OSError) as error:
        print(f"publication verification: {error}", file=sys.stderr)
        return 1
    print(f"publication verification passed: {args.release_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
