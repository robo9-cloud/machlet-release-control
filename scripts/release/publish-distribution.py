#!/usr/bin/env python3
"""Publish verified Machlet release bytes without rebuilding or overwriting them."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Mapping, Protocol, Sequence


VERSION_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
CHANNEL_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
ACTOR_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
ATTEMPT_PATTERN = re.compile(r"^[1-9][0-9]*\.[1-9][0-9]*$")
CONTROL_RUN_URL_PATTERN = re.compile(
    r"^https://github\.com/robo9-cloud/machlet-release-control/actions/runs/[1-9][0-9]*$"
)
BUCKET_PATTERN = re.compile(r"^(?![0-9]+(?:\.[0-9]+){3}$)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
DISTRIBUTION_PATTERN = re.compile(r"^[A-Z0-9]{8,32}$")
MAXIMUM_MANIFEST_BYTES = 4 * 1024 * 1024
MAXIMUM_ARTIFACT_BYTES = 2**31
REQUIRED_GATES = {
    "compliance",
    "disclosure_audit",
    "native_smoke",
    "release_audit",
    "signatures",
}
ALLOWED_MEDIA_TYPES = {
    "application/gzip",
    "application/json",
    "application/octet-stream",
    "application/zip",
    "text/plain; charset=utf-8",
}
PUBLICATION_FIELDS = {
    "artifacts",
    "binary_terms",
    "commit",
    "gates",
    "product",
    "published_at",
    "schema_version",
    "signing_scheme",
    "version",
}
ALLOWED_CHANNELS = {"preview", "stable"}
REQUIRED_INSTALLERS = {"install.sh", "install.ps1", "uninstall.sh", "uninstall.ps1"}
IMMUTABLE_CACHE_CONTROL = "public,max-age=31536000,immutable"
CHANNEL_CACHE_CONTROL = "public,max-age=60,must-revalidate"
UPDATE_MANIFEST_PATH = Path(__file__).with_name("validate-update-manifest.py")
PROMOTION_EVIDENCE_PATH = Path(__file__).with_name("promotion-evidence.py")


def load_update_manifest_validator():
    spec = importlib.util.spec_from_file_location(
        "machlet_update_manifest_validator", UPDATE_MANIFEST_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("update-manifest validator cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UPDATE_MANIFEST_VALIDATOR = load_update_manifest_validator()


def load_promotion_evidence_validator():
    spec = importlib.util.spec_from_file_location(
        "machlet_promotion_evidence_validator", PROMOTION_EVIDENCE_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("promotion-evidence validator cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


PROMOTION_EVIDENCE_VALIDATOR = load_promotion_evidence_validator()


class PublicationError(ValueError):
    """A sanitized publication validation or transport failure."""


def reject_duplicate_keys(pairs: Sequence[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PublicationError(f"JSON contains duplicate key {key!r}")
        result[key] = value
    return result


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as input_file:
            while chunk := input_file.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise PublicationError(f"cannot read publication artifact {path.name!r}") from error
    return digest.hexdigest()


def require_mapping(value: object, description: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise PublicationError(f"{description} must be an object")
    return value


def require_list(value: object, description: str) -> list[object]:
    if not isinstance(value, list):
        raise PublicationError(f"{description} must be an array")
    return value


def safe_name(value: object, description: str) -> str:
    if not isinstance(value, str) or not value:
        raise PublicationError(f"{description} must be a non-empty string")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or len(path.parts) != 1
        or path.name != value
        or value in {".", ".."}
        or "\\" in value
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", value)
    ):
        raise PublicationError(f"{description} is outside the filename allowlist")
    return value


def parse_timestamp(value: object) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise PublicationError("publication timestamp must be UTC RFC3339 ending in Z")
    try:
        timestamp = datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise PublicationError("publication timestamp is invalid") from error
    if timestamp.tzinfo != datetime.timezone.utc or timestamp.microsecond:
        raise PublicationError("publication timestamp must use whole UTC seconds")
    return value


def validate_base_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise PublicationError("distribution base URL must be an HTTPS origin without credentials")
    return value.rstrip("/")


def validate_public_https_url(value: object, description: str) -> str:
    if not isinstance(value, str):
        raise PublicationError(f"{description} must be an HTTPS URL")
    parsed = urllib.parse.urlsplit(value)
    hostname = parsed.hostname
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or hostname.lower() == "localhost"
        or hostname.lower().endswith((".local", ".internal", ".localhost"))
    ):
        raise PublicationError(f"{description} must be a public HTTPS URL")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not address.is_global:
            raise PublicationError(f"{description} must not use a private IP address")
    return value


@dataclass(frozen=True)
class Artifact:
    name: str
    path: Path
    size: int
    sha256: str
    media_type: str


@dataclass(frozen=True)
class Publication:
    directory: Path
    version: str
    commit: str
    published_at: str
    signing_scheme: str
    terms_url: str
    terms_version: str
    update_manifest: Mapping[str, object]
    update_manifest_sha256: str
    update_manifest_size: int
    manifest_path: Path
    manifest_content: bytes
    manifest_sha256: str
    artifacts: tuple[Artifact, ...]


@dataclass(frozen=True)
class PromotionAudit:
    attempt_id: str
    actor: str
    run_url: str
    occurred_at: str
    authorization_name: str
    authorization_content: bytes
    authorization_sha256: str

    def outcome(
        self,
        publication: Publication,
        evidence: object,
        outcome: str,
    ) -> tuple[str, bytes]:
        if outcome not in {"failed", "succeeded"}:
            raise PublicationError("promotion audit outcome is unsupported")
        name = f"{self.attempt_id}-{outcome}.json"
        content = canonical_json(
            {
                "schema_version": 1,
                "product": "machlet",
                "event": "stable-promotion",
                "outcome": outcome,
                "actor": self.actor,
                "run_url": self.run_url,
                "attempt_id": self.attempt_id,
                "occurred_at": self.occurred_at,
                "release": {
                    "id": publication.version,
                    "commit": publication.commit,
                    "publication_manifest_sha256": publication.manifest_sha256,
                },
                "promotion_evidence_sha256": evidence.manifest_sha256,
            }
        )
        return name, content


@dataclass(frozen=True)
class PublicationPlan:
    bucket: str
    distribution_id: str
    base_url: str
    channel: str
    release_prefix: str
    channel_key: str
    publication: Publication
    channel_content: bytes
    promotion_evidence: object | None = None
    promotion_audit: PromotionAudit | None = None

    def as_document(self) -> dict[str, object]:
        objects = [
            {
                "key": f"{self.release_prefix}/{artifact.name}",
                "sha256": artifact.sha256,
                "size": artifact.size,
                "content_type": artifact.media_type,
                "cache_control": IMMUTABLE_CACHE_CONTROL,
            }
            for artifact in self.publication.artifacts
        ]
        objects.append(
            {
                "key": f"{self.release_prefix}/publication-manifest.json",
                "sha256": self.publication.manifest_sha256,
                "size": len(self.publication.manifest_content),
                "content_type": "application/json",
                "cache_control": IMMUTABLE_CACHE_CONTROL,
            }
        )
        if self.promotion_evidence is not None:
            for evidence_file in self.promotion_evidence.files:
                objects.append(
                    {
                        "key": f"{self.release_prefix}/evidence/{evidence_file.name}",
                        "sha256": evidence_file.sha256,
                        "size": evidence_file.size,
                        "content_type": evidence_file.media_type,
                        "cache_control": IMMUTABLE_CACHE_CONTROL,
                    }
                )
        if self.promotion_audit is not None:
            objects.append(
                {
                    "key": (
                        f"{self.release_prefix}/audit/"
                        f"{self.promotion_audit.authorization_name}"
                    ),
                    "sha256": self.promotion_audit.authorization_sha256,
                    "size": len(self.promotion_audit.authorization_content),
                    "content_type": "application/json",
                    "cache_control": IMMUTABLE_CACHE_CONTROL,
                }
            )
        return {
            "schema_version": 1,
            "bucket": self.bucket,
            "distribution_id": self.distribution_id,
            "base_url": self.base_url,
            "channel": self.channel,
            "immutable_objects": objects,
            "channel_object": {
                "key": self.channel_key,
                "sha256": sha256_bytes(self.channel_content),
                "size": len(self.channel_content),
                "content_type": "application/json",
                "cache_control": CHANNEL_CACHE_CONTROL,
            },
        }


def load_publication(directory: Path) -> Publication:
    try:
        directory = directory.resolve(strict=True)
    except OSError as error:
        raise PublicationError("publication directory is unavailable") from error
    if not directory.is_dir() or directory.is_symlink():
        raise PublicationError("publication directory must be a regular directory")
    manifest_path = directory / "publication-manifest.json"
    try:
        if not manifest_path.is_file() or manifest_path.is_symlink():
            raise PublicationError("publication manifest must be a regular file")
        manifest_size = manifest_path.stat().st_size
        if not 1 <= manifest_size <= MAXIMUM_MANIFEST_BYTES:
            raise PublicationError("publication manifest size is outside policy")
        manifest_content = manifest_path.read_bytes()
    except PublicationError:
        raise
    except OSError as error:
        raise PublicationError("cannot read publication manifest") from error
    if len(manifest_content) != manifest_size:
        raise PublicationError("publication manifest changed while it was read")
    try:
        document = json.loads(
            manifest_content.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
    except (UnicodeError, json.JSONDecodeError, PublicationError) as error:
        raise PublicationError("cannot load publication manifest") from error
    manifest = require_mapping(document, "publication manifest")
    if set(manifest) != PUBLICATION_FIELDS:
        raise PublicationError("publication manifest field allowlist changed")
    if manifest_content != canonical_json(manifest):
        raise PublicationError("publication manifest is not canonical JSON")
    if manifest.get("schema_version") != 1 or manifest.get("product") != "machlet":
        raise PublicationError("publication manifest product or schema is unsupported")

    version = manifest.get("version")
    commit = manifest.get("commit")
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise PublicationError("publication version must use YYYY.MM.DD-COMMIT_ID")
    try:
        datetime.datetime.strptime(version[:10], "%Y.%m.%d")
    except ValueError as error:
        raise PublicationError("publication version contains an invalid date") from error
    if (
        not isinstance(commit, str)
        or not COMMIT_PATTERN.fullmatch(commit)
        or commit[:12] != version.rsplit("-", 1)[1]
    ):
        raise PublicationError("publication commit does not match the release version")
    published_at = parse_timestamp(manifest.get("published_at"))

    terms = require_mapping(manifest.get("binary_terms"), "binary terms")
    if set(terms) != {"url", "version"}:
        raise PublicationError("binary terms must contain only URL and version")
    terms_url = terms.get("url")
    terms_version = terms.get("version")
    if (
        not isinstance(terms_version, str)
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", terms_version)
    ):
        raise PublicationError("binary terms URL or version is invalid")
    terms_url = validate_public_https_url(terms_url, "binary terms URL")

    signing_scheme = manifest.get("signing_scheme")
    if signing_scheme not in {"sigstore-keyless-v1", "aws-kms-v1"}:
        raise PublicationError("publication signing scheme is unsupported or unsigned")

    raw_artifacts = require_list(manifest.get("artifacts"), "publication artifacts")
    if not raw_artifacts:
        raise PublicationError("publication manifest has no artifacts")
    artifacts: list[Artifact] = []
    artifacts_by_name: dict[str, Artifact] = {}
    names: set[str] = set()
    release_manifest_sha256: str | None = None
    for raw_artifact in raw_artifacts:
        item = require_mapping(raw_artifact, "publication artifact")
        if set(item) != {"media_type", "name", "sha256", "size"}:
            raise PublicationError("publication artifact fields changed")
        name = safe_name(item.get("name"), "publication artifact name")
        if name == "publication-manifest.json" or name in names:
            raise PublicationError("publication artifact name is reserved or duplicated")
        names.add(name)
        digest = item.get("sha256")
        size = item.get("size")
        media_type = item.get("media_type")
        if not isinstance(digest, str) or not SHA256_PATTERN.fullmatch(digest):
            raise PublicationError(f"publication artifact {name!r} has an invalid digest")
        if not isinstance(size, int) or not 1 <= size <= MAXIMUM_ARTIFACT_BYTES:
            raise PublicationError(f"publication artifact {name!r} has an invalid size")
        if not isinstance(media_type, str) or media_type not in ALLOWED_MEDIA_TYPES:
            raise PublicationError(f"publication artifact {name!r} has an invalid media type")
        path = directory / name
        if not path.is_file() or path.is_symlink():
            raise PublicationError(f"publication artifact {name!r} is not a regular file")
        if path.stat().st_size != size or sha256_file(path) != digest:
            raise PublicationError(f"publication artifact {name!r} does not match its manifest")
        if name == "release-manifest.json":
            release_manifest_sha256 = digest
        artifact = Artifact(name, path, size, digest, media_type)
        artifacts.append(artifact)
        artifacts_by_name[name] = artifact
    if not REQUIRED_INSTALLERS.issubset(artifacts_by_name):
        raise PublicationError("publication is missing a required installer asset")
    if release_manifest_sha256 is None:
        raise PublicationError("publication must contain release-manifest.json")
    if [artifact.name for artifact in artifacts] != sorted(names):
        raise PublicationError("publication artifacts must be sorted by name")

    update_artifact = artifacts_by_name.get("update-manifest.json")
    if update_artifact is None:
        raise PublicationError("publication must contain update-manifest.json")
    try:
        update_document = json.loads(
            update_artifact.path.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
        raw_update = require_mapping(update_document, "update manifest")
        raw_release = require_mapping(raw_update.get("release"), "update release")
        raw_base_url = raw_release.get("immutable_base_url")
        placeholder_update = False
        if isinstance(raw_base_url, str):
            update_hostname = urllib.parse.urlsplit(raw_base_url).hostname
            placeholder_update = bool(
                update_hostname
                and update_hostname.lower().endswith((".invalid", ".example", ".test"))
            )
        UPDATE_MANIFEST_VALIDATOR.validate_manifest(
            update_document, "producer", allow_placeholders=placeholder_update
        )
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        PublicationError,
        UPDATE_MANIFEST_VALIDATOR.ManifestError,
    ) as error:
        raise PublicationError("publication update manifest is invalid") from error
    update_manifest = require_mapping(update_document, "update manifest")

    def referenced_artifact(reference: object, description: str) -> Artifact:
        item = require_mapping(reference, description)
        url = item.get("url")
        if not isinstance(url, str):
            raise PublicationError(f"{description} URL is invalid")
        name = urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
        artifact = artifacts_by_name.get(name)
        if artifact is None:
            raise PublicationError(f"{description} is absent from the publication")
        digest = item.get("sha256")
        size = item.get("size")
        if digest is not None and (digest != artifact.sha256 or size != artifact.size):
            raise PublicationError(f"{description} does not match the publication artifact")
        return artifact

    for index, raw_platform in enumerate(
        require_list(update_manifest.get("platforms"), "update platforms")
    ):
        platform = require_mapping(raw_platform, f"update platform {index}")
        referenced_artifact(platform.get("archive"), f"update platform {index} archive")
        referenced_artifact(platform.get("sbom"), f"update platform {index} SBOM")
        referenced_artifact(platform.get("notices"), f"update platform {index} notices")
        for signature_index, signature in enumerate(
            require_list(platform.get("signatures"), f"update platform {index} signatures")
        ):
            referenced_artifact(
                signature,
                f"update platform {index} signature {signature_index}",
            )
    verification = require_mapping(
        update_manifest.get("manifest_verification"), "update manifest verification"
    )
    referenced_artifact(
        {"url": verification.get("bundle_url")}, "update manifest verification bundle"
    )

    try:
        found_names = {entry.name for entry in directory.iterdir()}
    except OSError as error:
        raise PublicationError("cannot enumerate publication directory") from error
    expected_names = names | {"publication-manifest.json"}
    if found_names != expected_names:
        raise PublicationError("publication directory files do not match the manifest allowlist")

    gates = require_mapping(manifest.get("gates"), "publication gates")
    if set(gates) != REQUIRED_GATES:
        raise PublicationError("publication gate allowlist is incomplete")
    for name in sorted(REQUIRED_GATES):
        gate = require_mapping(gates[name], f"publication gate {name}")
        if set(gate) != {"status", "subject_sha256"}:
            raise PublicationError(f"publication gate {name} fields changed")
        if gate.get("status") != "passed" or gate.get("subject_sha256") != release_manifest_sha256:
            raise PublicationError(f"publication gate {name} is missing, stale, or failed")

    return Publication(
        directory=directory,
        version=version,
        commit=commit,
        published_at=published_at,
        signing_scheme=signing_scheme,
        terms_url=terms_url,
        terms_version=terms_version,
        update_manifest=update_manifest,
        update_manifest_sha256=update_artifact.sha256,
        update_manifest_size=update_artifact.size,
        manifest_path=manifest_path,
        manifest_content=manifest_content,
        manifest_sha256=sha256_bytes(manifest_content),
        artifacts=tuple(artifacts),
    )


def build_plan(
    publication: Publication,
    bucket: str,
    distribution_id: str,
    base_url: str,
    channel: str,
    promotion_evidence: object | None = None,
    promotion_audit: PromotionAudit | None = None,
) -> PublicationPlan:
    if not BUCKET_PATTERN.fullmatch(bucket):
        raise PublicationError("S3 bucket name is invalid")
    if not DISTRIBUTION_PATTERN.fullmatch(distribution_id):
        raise PublicationError("CloudFront distribution ID is invalid")
    base_url = validate_base_url(base_url)
    if not CHANNEL_PATTERN.fullmatch(channel) or channel not in ALLOWED_CHANNELS:
        raise PublicationError("channel must be preview or stable")
    if channel == "stable" and promotion_evidence is None:
        raise PublicationError("stable publication requires signed promotion evidence")
    if channel == "stable" and promotion_audit is None:
        raise PublicationError("stable publication requires an append-only promotion audit")
    if channel != "stable" and promotion_evidence is not None:
        raise PublicationError("promotion evidence is allowed only for the stable channel")
    if channel != "stable" and promotion_audit is not None:
        raise PublicationError("promotion audit is allowed only for the stable channel")
    release_prefix = f"releases/{publication.version}"
    expected_release_base = f"{base_url}/{release_prefix}"
    update_release = require_mapping(publication.update_manifest.get("release"), "update release")
    update_terms = require_mapping(
        publication.update_manifest.get("binary_terms"), "update binary terms"
    )
    if (
        publication.update_manifest.get("channel") != channel
        or update_release.get("id") != publication.version
        or update_release.get("commit") != publication.commit
        or update_release.get("published_at") != publication.published_at
        or update_release.get("immutable_base_url") != expected_release_base
        or update_terms.get("url") != publication.terms_url
        or update_terms.get("version") != publication.terms_version
    ):
        raise PublicationError(
            "update manifest does not match the publication, channel, terms, or origin"
        )
    manifest_key = f"{release_prefix}/publication-manifest.json"
    manifest_url = f"{base_url}/{manifest_key}"
    channel_document = {
        "schema_version": 1,
        "product": "machlet",
        "channel": channel,
        "version": publication.version,
        "commit": publication.commit,
        "published_at": publication.published_at,
        "signing_scheme": publication.signing_scheme,
        "update_manifest": {
            "url": f"{expected_release_base}/update-manifest.json",
            "sha256": publication.update_manifest_sha256,
            "size": publication.update_manifest_size,
            "verification": publication.update_manifest["manifest_verification"],
        },
        "publication_manifest": {
            "url": manifest_url,
            "sha256": publication.manifest_sha256,
            "size": len(publication.manifest_content),
        },
    }
    if promotion_evidence is not None:
        if (
            promotion_evidence.version != publication.version
            or promotion_evidence.commit != publication.commit
        ):
            raise PublicationError("promotion evidence refers to another release")
        channel_document["promotion_evidence"] = {
            "url": f"{expected_release_base}/evidence/promotion-evidence.json",
            "sha256": promotion_evidence.manifest_sha256,
            "size": promotion_evidence.manifest_size,
            "verification": {
                "scheme": "sigstore-keyless-v1",
                "bundle_url": (
                    f"{expected_release_base}/evidence/"
                    "promotion-evidence.json.sigstore.json"
                ),
                "issuer": promotion_evidence.issuer,
                "identity": promotion_evidence.identity,
            },
        }
        assert promotion_audit is not None
        channel_document["promotion_audit"] = {
            "authorization_url": (
                f"{expected_release_base}/audit/"
                f"{promotion_audit.authorization_name}"
            ),
            "authorization_sha256": promotion_audit.authorization_sha256,
            "attempt_id": promotion_audit.attempt_id,
            "run_url": promotion_audit.run_url,
        }
    return PublicationPlan(
        bucket=bucket,
        distribution_id=distribution_id,
        base_url=base_url,
        channel=channel,
        release_prefix=release_prefix,
        channel_key=f"channels/{channel}.json",
        publication=publication,
        channel_content=canonical_json(channel_document),
        promotion_evidence=promotion_evidence,
        promotion_audit=promotion_audit,
    )


def build_promotion_audit(
    publication: Publication,
    evidence: object,
    actor: str,
    run_url: str,
    attempt_id: str,
    occurred_at: str,
) -> PromotionAudit:
    if not ACTOR_PATTERN.fullmatch(actor):
        raise PublicationError("promotion actor is invalid")
    if not CONTROL_RUN_URL_PATTERN.fullmatch(run_url):
        raise PublicationError("promotion run URL is not the public control repository")
    if not ATTEMPT_PATTERN.fullmatch(attempt_id):
        raise PublicationError("promotion attempt ID must use RUN_ID.RUN_ATTEMPT")
    parse_timestamp(occurred_at)
    name = f"{attempt_id}-authorized.json"
    content = canonical_json(
        {
            "schema_version": 1,
            "product": "machlet",
            "event": "stable-promotion",
            "outcome": "authorized",
            "actor": actor,
            "run_url": run_url,
            "attempt_id": attempt_id,
            "occurred_at": occurred_at,
            "release": {
                "id": publication.version,
                "commit": publication.commit,
                "publication_manifest_sha256": publication.manifest_sha256,
            },
            "promotion_evidence_sha256": evidence.manifest_sha256,
        }
    )
    return PromotionAudit(
        attempt_id=attempt_id,
        actor=actor,
        run_url=run_url,
        occurred_at=occurred_at,
        authorization_name=name,
        authorization_content=content,
        authorization_sha256=sha256_bytes(content),
    )


class StorageClient(Protocol):
    def head(self, key: str) -> Mapping[str, object] | None: ...

    def get(self, key: str) -> bytes: ...

    def put_file(
        self, key: str, path: Path, digest: str, media_type: str, cache_control: str
    ) -> None: ...

    def put_bytes(
        self,
        key: str,
        content: bytes,
        digest: str,
        media_type: str,
        cache_control: str,
        etag: str | None,
    ) -> None: ...

    def invalidate(self, path: str) -> None: ...


def matching_remote(head: Mapping[str, object], size: int, digest: str) -> bool:
    metadata = head.get("Metadata")
    return (
        isinstance(head.get("ContentLength"), int)
        and head["ContentLength"] == size
        and isinstance(metadata, dict)
        and metadata.get("sha256") == digest
    )


def _append_promotion_outcome(
    plan: PublicationPlan,
    client: StorageClient,
    verify_download: Callable[[str, str, int], None],
    outcome: str,
    verify_public: bool,
) -> str:
    assert plan.promotion_audit is not None
    assert plan.promotion_evidence is not None
    audit_name, audit_content = plan.promotion_audit.outcome(
        plan.publication,
        plan.promotion_evidence,
        outcome,
    )
    audit_digest = sha256_bytes(audit_content)
    audit_key = f"{plan.release_prefix}/audit/{audit_name}"
    existing_audit = client.head(audit_key)
    if existing_audit is None:
        client.put_bytes(
            audit_key,
            audit_content,
            audit_digest,
            "application/json",
            IMMUTABLE_CACHE_CONTROL,
            etag=None,
        )
    elif not matching_remote(existing_audit, len(audit_content), audit_digest):
        raise PublicationError("append-only promotion outcome audit conflicts")
    audit_url = f"{plan.base_url}/{audit_key}"
    if verify_public:
        verify_download(audit_url, audit_digest, len(audit_content))
    return audit_url


def _publish(
    plan: PublicationPlan,
    client: StorageClient,
    verify_download: Callable[[str, str, int], None],
) -> dict[str, object]:
    for artifact in plan.publication.artifacts:
        if artifact.path.stat().st_size != artifact.size or sha256_file(
            artifact.path
        ) != artifact.sha256:
            raise PublicationError(
                f"publication artifact {artifact.name!r} changed before upload"
            )
    if plan.promotion_evidence is not None:
        for evidence_file in plan.promotion_evidence.files:
            try:
                unchanged = (
                    evidence_file.path.stat().st_size == evidence_file.size
                    and sha256_file(evidence_file.path) == evidence_file.sha256
                )
            except OSError as error:
                raise PublicationError(
                    f"promotion evidence {evidence_file.name!r} became unavailable"
                ) from error
            if not unchanged:
                raise PublicationError(
                    f"promotion evidence {evidence_file.name!r} changed before upload"
                )
    immutable: list[tuple[str, Path | None, bytes | None, str, int, str]] = [
        (
            f"{plan.release_prefix}/{artifact.name}",
            artifact.path,
            None,
            artifact.sha256,
            artifact.size,
            artifact.media_type,
        )
        for artifact in plan.publication.artifacts
    ]
    immutable.append(
        (
            f"{plan.release_prefix}/publication-manifest.json",
            None,
            plan.publication.manifest_content,
            plan.publication.manifest_sha256,
            len(plan.publication.manifest_content),
            "application/json",
        )
    )
    if plan.promotion_evidence is not None:
        immutable.extend(
            (
                f"{plan.release_prefix}/evidence/{evidence_file.name}",
                evidence_file.path,
                None,
                evidence_file.sha256,
                evidence_file.size,
                evidence_file.media_type,
            )
            for evidence_file in plan.promotion_evidence.files
        )
    if plan.promotion_audit is not None:
        immutable.insert(
            0,
            (
                f"{plan.release_prefix}/audit/{plan.promotion_audit.authorization_name}",
                None,
                plan.promotion_audit.authorization_content,
                plan.promotion_audit.authorization_sha256,
                len(plan.promotion_audit.authorization_content),
                "application/json",
            ),
        )
    uploaded = 0
    reused = 0
    for key, path, content, digest, size, media_type in immutable:
        head = client.head(key)
        if head is not None:
            if not matching_remote(head, size, digest):
                raise PublicationError(f"immutable object conflict at {key!r}")
            reused += 1
        elif path is not None:
            client.put_file(key, path, digest, media_type, IMMUTABLE_CACHE_CONTROL)
            uploaded += 1
        else:
            assert content is not None
            client.put_bytes(
                key,
                content,
                digest,
                media_type,
                IMMUTABLE_CACHE_CONTROL,
                etag=None,
            )
            uploaded += 1
        verify_download(f"{plan.base_url}/{key}", digest, size)

    channel_digest = sha256_bytes(plan.channel_content)
    existing = client.head(plan.channel_key)
    changed = False
    if existing is None:
        client.put_bytes(
            plan.channel_key,
            plan.channel_content,
            channel_digest,
            "application/json",
            CHANNEL_CACHE_CONTROL,
            etag=None,
        )
        changed = True
    else:
        current = client.get(plan.channel_key)
        if current != plan.channel_content:
            etag = existing.get("ETag")
            if not isinstance(etag, str) or not etag:
                raise PublicationError("existing channel pointer has no usable ETag")
            client.put_bytes(
                plan.channel_key,
                plan.channel_content,
                channel_digest,
                "application/json",
                CHANNEL_CACHE_CONTROL,
                etag=etag,
            )
            changed = True
    if changed:
        client.invalidate(f"/{plan.channel_key}")
    channel_url = f"{plan.base_url}/{plan.channel_key}"
    try:
        verify_download(channel_url, channel_digest, len(plan.channel_content))
    except PublicationError:
        if changed:
            raise
        # A previous run can commit the atomic S3 pointer and fail before its
        # invalidation finishes. Recover that exact idempotent retry without
        # rewriting the pointer or waiting for the bounded cache to expire.
        client.invalidate(f"/{plan.channel_key}")
        verify_download(channel_url, channel_digest, len(plan.channel_content))
    if plan.channel == "stable":
        for artifact in plan.publication.artifacts:
            if artifact.name.endswith((".tar.gz", ".zip")):
                verify_download(
                    f"{plan.base_url}/{plan.release_prefix}/{artifact.name}",
                    artifact.sha256,
                    artifact.size,
                )
    audit_url = None
    if plan.promotion_audit is not None:
        audit_url = _append_promotion_outcome(
            plan,
            client,
            verify_download,
            "succeeded",
            verify_public=True,
        )
    return {
        "schema_version": 1,
        "version": plan.publication.version,
        "commit": plan.publication.commit,
        "channel": plan.channel,
        "uploaded_immutable_objects": uploaded,
        "reused_immutable_objects": reused,
        "channel_changed": changed,
        "channel_url": channel_url,
        "audit_url": audit_url,
    }


def publish(
    plan: PublicationPlan,
    client: StorageClient,
    verify_download: Callable[[str, str, int], None],
) -> dict[str, object]:
    try:
        return _publish(plan, client, verify_download)
    except (PublicationError, OSError):
        if plan.promotion_audit is not None:
            try:
                _append_promotion_outcome(
                    plan,
                    client,
                    verify_download,
                    "failed",
                    verify_public=False,
                )
            except PublicationError as audit_error:
                raise PublicationError(
                    "promotion failed and its append-only failure audit could not be recorded"
                ) from audit_error
        raise


class AwsCliClient:
    def __init__(
        self,
        aws: str,
        bucket: str,
        distribution_id: str,
        profile: str | None,
        region: str | None,
    ) -> None:
        self.aws = aws
        self.bucket = bucket
        self.distribution_id = distribution_id
        self.global_args = ["--no-cli-pager", "--output", "json"]
        if profile:
            self.global_args.extend(["--profile", profile])
        if region:
            self.global_args.extend(["--region", region])

    def command(self, args: Sequence[str], *, allow_missing: bool = False) -> object:
        try:
            completed = subprocess.run(
                [self.aws, *self.global_args, *args],
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise PublicationError("AWS CLI invocation failed") from error
        if completed.returncode != 0:
            error_text = f"{completed.stdout}\n{completed.stderr}"
            if allow_missing and re.search(r"(?:404|NoSuchKey|Not Found)", error_text):
                return None
            raise PublicationError("AWS CLI request failed; inspect the protected workflow log")
        if not completed.stdout.strip():
            return {}
        try:
            return json.loads(completed.stdout, object_pairs_hook=reject_duplicate_keys)
        except (json.JSONDecodeError, PublicationError) as error:
            raise PublicationError("AWS CLI returned invalid JSON") from error

    def head(self, key: str) -> Mapping[str, object] | None:
        response = self.command(
            ["s3api", "head-object", "--bucket", self.bucket, "--key", key],
            allow_missing=True,
        )
        if response is None:
            return None
        return require_mapping(response, "AWS head-object response")

    def get(self, key: str) -> bytes:
        with tempfile.TemporaryDirectory(prefix="machlet-channel-") as temporary:
            destination = Path(temporary) / "object"
            self.command(
                [
                    "s3api",
                    "get-object",
                    "--bucket",
                    self.bucket,
                    "--key",
                    key,
                    str(destination),
                ]
            )
            try:
                return destination.read_bytes()
            except OSError as error:
                raise PublicationError("cannot read downloaded channel pointer") from error

    def put_file(
        self, key: str, path: Path, digest: str, media_type: str, cache_control: str
    ) -> None:
        self.command(
            [
                "s3api",
                "put-object",
                "--bucket",
                self.bucket,
                "--key",
                key,
                "--body",
                str(path),
                "--content-type",
                media_type,
                "--cache-control",
                cache_control,
                "--metadata",
                f"sha256={digest}",
                "--if-none-match",
                "*",
            ]
        )

    def put_bytes(
        self,
        key: str,
        content: bytes,
        digest: str,
        media_type: str,
        cache_control: str,
        etag: str | None,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="machlet-publication-") as temporary:
            source = Path(temporary) / "object"
            source.write_bytes(content)
            args = [
                "s3api",
                "put-object",
                "--bucket",
                self.bucket,
                "--key",
                key,
                "--body",
                str(source),
                "--content-type",
                media_type,
                "--cache-control",
                cache_control,
                "--metadata",
                f"sha256={digest}",
            ]
            args.extend(["--if-match", etag] if etag else ["--if-none-match", "*"])
            self.command(args)

    def invalidate(self, path: str) -> None:
        response = require_mapping(
            self.command(
                [
                    "cloudfront",
                    "create-invalidation",
                    "--distribution-id",
                    self.distribution_id,
                    "--paths",
                    path,
                ]
            ),
            "CloudFront invalidation response",
        )
        invalidation = require_mapping(response.get("Invalidation"), "CloudFront invalidation")
        identifier = invalidation.get("Id")
        if not isinstance(identifier, str) or not identifier:
            raise PublicationError("CloudFront invalidation response has no ID")
        self.command(
            [
                "cloudfront",
                "wait",
                "invalidation-completed",
                "--distribution-id",
                self.distribution_id,
                "--id",
                identifier,
            ]
        )


def download_verifier(attempts: int, delay_seconds: float) -> Callable[[str, str, int], None]:
    def verify(url: str, expected_digest: str, expected_size: int) -> None:
        for attempt in range(attempts):
            try:
                request = urllib.request.Request(
                    url, headers={"User-Agent": "machlet-release-verifier/1"}
                )
                with urllib.request.urlopen(request, timeout=30) as response:
                    digest = hashlib.sha256()
                    size = 0
                    while chunk := response.read(1024 * 1024):
                        size += len(chunk)
                        if size > expected_size:
                            raise PublicationError("anonymous download exceeds its expected size")
                        digest.update(chunk)
                    if size == expected_size and digest.hexdigest() == expected_digest:
                        return
            except (OSError, urllib.error.URLError, PublicationError):
                pass
            if attempt + 1 < attempts:
                time.sleep(delay_seconds)
        raise PublicationError("anonymous CloudFront download did not match the promoted object")

    return verify


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-directory", required=True, type=Path)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--distribution-id", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--promotion-evidence-directory", type=Path)
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--actor")
    parser.add_argument("--run-url")
    parser.add_argument("--attempt-id")
    parser.add_argument("--audit-time")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--aws", default="aws")
    parser.add_argument("--aws-profile")
    parser.add_argument("--aws-region")
    parser.add_argument("--verification-attempts", type=int, default=12)
    parser.add_argument("--verification-delay-seconds", type=float, default=5.0)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if not 1 <= args.verification_attempts <= 60:
            raise PublicationError("verification attempts must be between 1 and 60")
        if not 0 <= args.verification_delay_seconds <= 60:
            raise PublicationError("verification delay must be between 0 and 60 seconds")
        publication = load_publication(args.publication_directory)
        promotion_evidence = None
        if args.promotion_evidence_directory is not None:
            promotion_evidence = PROMOTION_EVIDENCE_VALIDATOR.load_evidence(
                args.promotion_evidence_directory,
                publication,
            )
            PROMOTION_EVIDENCE_VALIDATOR.verify_signature(
                promotion_evidence,
                args.cosign,
            )
        promotion_audit = None
        if args.channel == "stable":
            if (
                promotion_evidence is None
                or args.actor is None
                or args.run_url is None
                or args.attempt_id is None
                or args.audit_time is None
            ):
                raise PublicationError(
                    "stable publication requires evidence, actor, run URL, attempt ID, and audit time"
                )
            promotion_audit = build_promotion_audit(
                publication,
                promotion_evidence,
                args.actor,
                args.run_url,
                args.attempt_id,
                args.audit_time,
            )
        elif any((args.actor, args.run_url, args.attempt_id, args.audit_time)):
            raise PublicationError("promotion audit arguments are allowed only for stable")
        plan = build_plan(
            publication,
            args.bucket,
            args.distribution_id,
            args.base_url,
            args.channel,
            promotion_evidence,
            promotion_audit,
        )
        if args.dry_run:
            result = plan.as_document()
        else:
            client = AwsCliClient(
                args.aws,
                args.bucket,
                args.distribution_id,
                args.aws_profile,
                args.aws_region,
            )
            result = publish(
                plan,
                client,
                download_verifier(
                    args.verification_attempts, args.verification_delay_seconds
                ),
            )
    except (PublicationError, PROMOTION_EVIDENCE_VALIDATOR.EvidenceError, OSError) as error:
        message = error if isinstance(error, PublicationError) else PublicationError(
            "publication operation failed"
        )
        print(f"release publication: {message}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
