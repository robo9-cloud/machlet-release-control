#!/usr/bin/env python3
"""Validate the signed, fail-closed evidence required for stable promotion."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence


SIGSTORE_ISSUER = "https://token.actions.githubusercontent.com"
CONTROL_REPOSITORY = "robo9-cloud/machlet-release-control"
PROMOTION_IDENTITY = (
    "https://github.com/robo9-cloud/machlet-release-control/"
    ".github/workflows/promote-release.yml@refs/heads/main"
)
VERSION_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
RUN_URL_PATTERN = re.compile(
    r"^https://github\.com/robo9-cloud/machlet-release-control/actions/runs/[1-9][0-9]*$"
)
MAXIMUM_FILE_BYTES = 4 * 1024 * 1024
MAXIMUM_EVIDENCE_AGE = dt.timedelta(days=7)

PLATFORM_GATE_ARCHIVES = {
    "native-linux-amd64": "linux_amd64",
    "native-linux-arm64": "linux_arm64",
    "native-windows-amd64": "windows_amd64",
    "native-windows-arm64": "windows_arm64",
    "native-darwin-amd64": "darwin_amd64",
    "native-darwin-arm64": "darwin_arm64",
    "authenticode-windows-amd64": "windows_amd64",
    "authenticode-windows-arm64": "windows_arm64",
    "notarization-darwin-amd64": "darwin_amd64",
    "notarization-darwin-arm64": "darwin_arm64",
}
GATE_WORKFLOWS = {
    "binary-terms": "verify-candidate.yml",
    "release-audit": "verify-candidate.yml",
    "dependency-compliance": "verify-candidate.yml",
    "disclosure-audit": "verify-candidate.yml",
    "native-linux-amd64": "qualify-platforms.yml",
    "native-linux-arm64": "qualify-platforms.yml",
    "native-windows-amd64": "qualify-platforms.yml",
    "native-windows-arm64": "qualify-platforms.yml",
    "native-darwin-amd64": "qualify-platforms.yml",
    "native-darwin-arm64": "qualify-platforms.yml",
    "authenticode-windows-amd64": "sign-windows.yml",
    "authenticode-windows-arm64": "sign-windows.yml",
    "notarization-darwin-amd64": "sign-macos.yml",
    "notarization-darwin-arm64": "sign-macos.yml",
    "sigstore-provenance": "sign-release.yml",
    "public-docs": "verify-candidate.yml",
    "preview-anonymous-downloads": "preview-smoke.yml",
}
REQUIRED_GATES = frozenset(GATE_WORKFLOWS)


class EvidenceError(ValueError):
    """A sanitized promotion-evidence validation failure."""


@dataclass(frozen=True)
class EvidenceFile:
    name: str
    path: Path
    sha256: str
    size: int
    media_type: str = "application/json"


@dataclass(frozen=True)
class PromotionEvidence:
    directory: Path
    version: str
    commit: str
    generated_at: str
    expires_at: str
    manifest_sha256: str
    manifest_size: int
    issuer: str
    identity: str
    files: tuple[EvidenceFile, ...]


def reject_duplicate_keys(pairs: Sequence[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"JSON contains duplicate key {key!r}")
        result[key] = value
    return result


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def require_mapping(value: object, description: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{description} must be an object")
    return value


def require_list(value: object, description: str) -> list[object]:
    if not isinstance(value, list):
        raise EvidenceError(f"{description} must be an array")
    return value


def require_fields(value: Mapping[str, object], expected: set[str], description: str) -> None:
    if set(value) != expected:
        raise EvidenceError(f"{description} field allowlist changed")


def parse_timestamp(value: object, description: str) -> dt.datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise EvidenceError(f"{description} must be whole-second UTC RFC3339")
    try:
        timestamp = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise EvidenceError(f"{description} is invalid") from error
    if timestamp.tzinfo != dt.timezone.utc or timestamp.microsecond:
        raise EvidenceError(f"{description} must be whole-second UTC RFC3339")
    return timestamp


def safe_name(value: object, description: str) -> str:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", value)
        or value in {".", ".."}
    ):
        raise EvidenceError(f"{description} is outside the filename allowlist")
    return value


def read_canonical_json(path: Path, description: str) -> tuple[Mapping[str, object], bytes]:
    try:
        if not path.is_file() or path.is_symlink():
            raise EvidenceError(f"{description} must be a regular file")
        size = path.stat().st_size
        if not 1 <= size <= MAXIMUM_FILE_BYTES:
            raise EvidenceError(f"{description} size is outside policy")
        content = path.read_bytes()
    except EvidenceError:
        raise
    except OSError as error:
        raise EvidenceError(f"cannot read {description}") from error
    if len(content) != size:
        raise EvidenceError(f"{description} changed while it was read")
    try:
        document = json.loads(
            content.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
    except (UnicodeError, json.JSONDecodeError, EvidenceError) as error:
        raise EvidenceError(f"cannot parse {description}") from error
    mapping = require_mapping(document, description)
    if content != canonical_json(mapping):
        raise EvidenceError(f"{description} is not canonical JSON")
    return mapping, content


def workflow_identity(filename: str) -> str:
    return (
        "https://github.com/robo9-cloud/machlet-release-control/"
        f".github/workflows/{filename}@refs/heads/main"
    )


def publication_subjects(publication: object) -> dict[str, tuple[str, int]]:
    subjects = {
        "publication-manifest.json": (
            str(getattr(publication, "manifest_sha256")),
            len(getattr(publication, "manifest_content")),
        )
    }
    for artifact in getattr(publication, "artifacts"):
        subjects[str(artifact.name)] = (str(artifact.sha256), int(artifact.size))
    return subjects


def expected_archive_name(version: str, platform: str) -> str:
    extension = "zip" if platform.startswith(("windows_", "darwin_")) else "tar.gz"
    return f"machlet_{version}_{platform}.{extension}"


def validate_gate(
    gate: Mapping[str, object],
    name: str,
    publication: object,
    generated_at: dt.datetime,
    subjects: Mapping[str, tuple[str, int]],
) -> None:
    require_fields(
        gate,
        {"schema_version", "gate", "status", "release", "verified_at", "producer", "subjects"},
        f"promotion gate {name}",
    )
    if gate.get("schema_version") != 1 or gate.get("gate") != name:
        raise EvidenceError(f"promotion gate {name} identity is invalid")
    if gate.get("status") != "passed":
        raise EvidenceError(f"promotion gate {name} did not pass")
    release = require_mapping(gate.get("release"), f"promotion gate {name} release")
    require_fields(
        release,
        {"id", "commit"},
        f"promotion gate {name} release",
    )
    if (
        release.get("id") != getattr(publication, "version")
        or release.get("commit") != getattr(publication, "commit")
    ):
        raise EvidenceError(f"promotion gate {name} refers to another release")
    verified_at = parse_timestamp(gate.get("verified_at"), f"promotion gate {name} time")
    if verified_at > generated_at or generated_at - verified_at > MAXIMUM_EVIDENCE_AGE:
        raise EvidenceError(f"promotion gate {name} is stale or from the future")

    producer = require_mapping(gate.get("producer"), f"promotion gate {name} producer")
    require_fields(
        producer,
        {"workflow_identity", "run_url", "runner_environment"},
        f"promotion gate {name} producer",
    )
    if producer.get("workflow_identity") != workflow_identity(GATE_WORKFLOWS[name]):
        raise EvidenceError(f"promotion gate {name} used an unauthorized workflow")
    if producer.get("runner_environment") != "github-hosted":
        raise EvidenceError(f"promotion gate {name} did not use an ephemeral hosted runner")
    run_url = producer.get("run_url")
    if not isinstance(run_url, str) or not RUN_URL_PATTERN.fullmatch(run_url):
        raise EvidenceError(f"promotion gate {name} has an invalid public run URL")

    raw_subjects = require_list(gate.get("subjects"), f"promotion gate {name} subjects")
    if not raw_subjects:
        raise EvidenceError(f"promotion gate {name} has no subjects")
    found: dict[str, tuple[str, int]] = {}
    ordered: list[str] = []
    for raw in raw_subjects:
        subject = require_mapping(raw, f"promotion gate {name} subject")
        require_fields(subject, {"name", "sha256", "size"}, f"promotion gate {name} subject")
        subject_name = safe_name(subject.get("name"), f"promotion gate {name} subject name")
        digest = subject.get("sha256")
        size = subject.get("size")
        if subject_name in found:
            raise EvidenceError(f"promotion gate {name} contains duplicate subjects")
        if (
            not isinstance(digest, str)
            or not SHA256_PATTERN.fullmatch(digest)
            or not isinstance(size, int)
            or size < 1
        ):
            raise EvidenceError(f"promotion gate {name} subject metadata is invalid")
        expected = subjects.get(subject_name)
        if expected is None or expected != (digest, size):
            raise EvidenceError(f"promotion gate {name} subject {subject_name!r} conflicts")
        found[subject_name] = (digest, size)
        ordered.append(subject_name)
    if ordered != sorted(ordered):
        raise EvidenceError(f"promotion gate {name} subjects are not sorted")
    publication_bound_gates = {
        "binary-terms",
        "release-audit",
        "dependency-compliance",
        "disclosure-audit",
        "public-docs",
    }
    if name in publication_bound_gates and "publication-manifest.json" not in found:
        raise EvidenceError(f"promotion gate {name} is not bound to the publication manifest")

    platform = PLATFORM_GATE_ARCHIVES.get(name)
    if platform and expected_archive_name(getattr(publication, "version"), platform) not in found:
        raise EvidenceError(f"promotion gate {name} does not cover its platform archive")
    if name == "dependency-compliance":
        required = {"THIRD-PARTY-NOTICES.txt"}
        required.update(subject for subject in subjects if subject.endswith(".cdx.json"))
        if not required.issubset(found):
            raise EvidenceError("dependency-compliance gate does not cover notices and all SBOMs")
    if name in {"sigstore-provenance", "preview-anonymous-downloads"}:
        required = {"release-manifest.json", "update-manifest.json"}
        required.update(
            expected_archive_name(getattr(publication, "version"), platform_name)
            for platform_name in {
                "linux_amd64", "linux_arm64", "windows_amd64",
                "windows_arm64", "darwin_amd64", "darwin_arm64",
            }
        )
        if not required.issubset(found):
            raise EvidenceError(f"promotion gate {name} does not cover all release archives")


def load_evidence(
    directory: Path,
    publication: object,
    now: dt.datetime | None = None,
) -> PromotionEvidence:
    now = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    if now.tzinfo != dt.timezone.utc:
        raise EvidenceError("promotion validation time must use UTC")
    try:
        directory = directory.resolve(strict=True)
    except OSError as error:
        raise EvidenceError("promotion evidence directory is unavailable") from error
    if not directory.is_dir() or directory.is_symlink():
        raise EvidenceError("promotion evidence directory must be a regular directory")

    manifest_path = directory / "promotion-evidence.json"
    manifest, manifest_content = read_canonical_json(manifest_path, "promotion evidence manifest")
    require_fields(
        manifest,
        {
            "schema_version", "product", "release", "binary_terms", "generated_at",
            "expires_at", "gates", "signature",
        },
        "promotion evidence manifest",
    )
    if manifest.get("schema_version") != 1 or manifest.get("product") != "machlet":
        raise EvidenceError("promotion evidence product or schema is unsupported")
    release = require_mapping(manifest.get("release"), "promotion evidence release")
    require_fields(
        release,
        {"id", "commit", "publication_manifest_sha256"},
        "promotion evidence release",
    )
    version = release.get("id")
    commit = release.get("commit")
    if (
        not isinstance(version, str)
        or not VERSION_PATTERN.fullmatch(version)
        or not isinstance(commit, str)
        or not COMMIT_PATTERN.fullmatch(commit)
        or commit[:12] != version.rsplit("-", 1)[1]
    ):
        raise EvidenceError("promotion evidence release identity is invalid")
    if (
        version != getattr(publication, "version")
        or commit != getattr(publication, "commit")
        or release.get("publication_manifest_sha256")
        != getattr(publication, "manifest_sha256")
    ):
        raise EvidenceError("promotion evidence refers to another publication")

    terms = require_mapping(manifest.get("binary_terms"), "promotion binary terms")
    require_fields(terms, {"url", "version"}, "promotion binary terms")
    if (
        terms.get("url") != getattr(publication, "terms_url")
        or terms.get("version") != getattr(publication, "terms_version")
    ):
        raise EvidenceError("promotion binary terms conflict with the publication")

    generated = parse_timestamp(manifest.get("generated_at"), "promotion generated_at")
    expires = parse_timestamp(manifest.get("expires_at"), "promotion expires_at")
    if generated > now or expires < now:
        raise EvidenceError("promotion evidence is expired or from the future")
    if expires <= generated or expires - generated > MAXIMUM_EVIDENCE_AGE:
        raise EvidenceError("promotion evidence validity window exceeds policy")

    signature = require_mapping(manifest.get("signature"), "promotion signature")
    require_fields(signature, {"scheme", "bundle", "issuer", "identity"}, "promotion signature")
    if (
        signature.get("scheme") != "sigstore-keyless-v1"
        or signature.get("bundle") != "promotion-evidence.json.sigstore.json"
        or signature.get("issuer") != SIGSTORE_ISSUER
        or signature.get("identity") != PROMOTION_IDENTITY
    ):
        raise EvidenceError("promotion evidence signature identity is not trusted")

    references = require_list(manifest.get("gates"), "promotion gate references")
    if len(references) != len(REQUIRED_GATES):
        raise EvidenceError("promotion evidence gate set is incomplete")
    gate_files: list[EvidenceFile] = []
    gate_names: list[str] = []
    subjects = publication_subjects(publication)
    for raw in references:
        reference = require_mapping(raw, "promotion gate reference")
        require_fields(reference, {"name", "file", "sha256", "size"}, "promotion gate reference")
        name = reference.get("name")
        if not isinstance(name, str) or name not in REQUIRED_GATES or name in gate_names:
            raise EvidenceError("promotion evidence gate name is unknown or duplicated")
        filename = safe_name(reference.get("file"), f"promotion gate {name} filename")
        if filename != f"gate-{name}.json":
            raise EvidenceError(f"promotion gate {name} filename is not canonical")
        path = directory / filename
        gate, content = read_canonical_json(path, f"promotion gate {name}")
        digest = sha256_bytes(content)
        if reference.get("sha256") != digest or reference.get("size") != len(content):
            raise EvidenceError(f"promotion gate {name} digest or size conflicts")
        validate_gate(gate, name, publication, generated, subjects)
        gate_names.append(name)
        gate_files.append(EvidenceFile(filename, path, digest, len(content)))
    if gate_names != sorted(REQUIRED_GATES):
        raise EvidenceError("promotion evidence gate references are not sorted")

    bundle_path = directory / "promotion-evidence.json.sigstore.json"
    try:
        if not bundle_path.is_file() or bundle_path.is_symlink():
            raise EvidenceError("promotion evidence Sigstore bundle must be a regular file")
        bundle_size = bundle_path.stat().st_size
        if not 1 <= bundle_size <= MAXIMUM_FILE_BYTES:
            raise EvidenceError("promotion evidence Sigstore bundle size is outside policy")
        bundle_digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    except EvidenceError:
        raise
    except OSError as error:
        raise EvidenceError("cannot read promotion evidence Sigstore bundle") from error

    expected_files = {
        "promotion-evidence.json",
        "promotion-evidence.json.sigstore.json",
        *(evidence.name for evidence in gate_files),
    }
    try:
        found_files = {entry.name for entry in directory.iterdir()}
    except OSError as error:
        raise EvidenceError("cannot enumerate promotion evidence directory") from error
    if found_files != expected_files:
        raise EvidenceError("promotion evidence directory files do not match the allowlist")

    files = [
        EvidenceFile(
            "promotion-evidence.json",
            manifest_path,
            sha256_bytes(manifest_content),
            len(manifest_content),
        ),
        EvidenceFile(
            "promotion-evidence.json.sigstore.json",
            bundle_path,
            bundle_digest,
            bundle_size,
        ),
        *gate_files,
    ]
    files.sort(key=lambda item: item.name)
    return PromotionEvidence(
        directory=directory,
        version=version,
        commit=commit,
        generated_at=str(manifest["generated_at"]),
        expires_at=str(manifest["expires_at"]),
        manifest_sha256=sha256_bytes(manifest_content),
        manifest_size=len(manifest_content),
        issuer=SIGSTORE_ISSUER,
        identity=PROMOTION_IDENTITY,
        files=tuple(files),
    )


def verify_signature(evidence: PromotionEvidence, cosign: str = "cosign") -> None:
    bundle = evidence.directory / "promotion-evidence.json.sigstore.json"
    manifest = evidence.directory / "promotion-evidence.json"
    try:
        completed = subprocess.run(
            [
                cosign,
                "verify-blob",
                "--bundle",
                str(bundle),
                "--certificate-identity",
                evidence.identity,
                "--certificate-oidc-issuer",
                evidence.issuer,
                str(manifest),
            ],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError("promotion evidence signature verifier failed") from error
    if completed.returncode != 0:
        raise EvidenceError("promotion evidence Sigstore verification failed")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-directory", required=True, type=Path)
    parser.add_argument("--publication-directory", required=True, type=Path)
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--now")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        # Import lazily so this validator remains reusable from the publisher.
        publisher_path = Path(__file__).with_name("publish-distribution.py")
        import importlib.util

        spec = importlib.util.spec_from_file_location("machlet_publish_distribution", publisher_path)
        if spec is None or spec.loader is None:
            raise EvidenceError("publication validator cannot be loaded")
        publisher = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = publisher
        spec.loader.exec_module(publisher)
        publication = publisher.load_publication(args.publication_directory)
        now = parse_timestamp(args.now, "validation time") if args.now else None
        evidence = load_evidence(args.evidence_directory, publication, now)
        verify_signature(evidence, args.cosign)
    except (EvidenceError, ValueError) as error:
        print(f"promotion evidence: {error}", file=sys.stderr)
        return 1
    print(
        f"promotion evidence verified for {evidence.version} "
        f"({evidence.manifest_sha256})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
