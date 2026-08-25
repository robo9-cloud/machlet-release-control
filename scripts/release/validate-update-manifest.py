#!/usr/bin/env python3
"""Validate Machlet's signed, platform-aware update-manifest contract."""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Mapping, Sequence


VERSION_PATTERN = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_PLATFORMS = {
    (operating_system, architecture)
    for operating_system in ("linux", "darwin", "windows")
    for architecture in ("amd64", "arm64")
}
TOP_FIELDS = {
    "binary_terms",
    "channel",
    "manifest_verification",
    "platforms",
    "product",
    "product_metadata",
    "release",
    "schema_version",
}
RELEASE_FIELDS = {"commit", "id", "immutable_base_url", "published_at"}
TERMS_FIELDS = {"url", "version"}
PRODUCT_METADATA_FIELDS = {"homepage_url", "support_url"}
PLATFORM_FIELDS = {
    "arch",
    "archive",
    "minimum_os",
    "notices",
    "os",
    "sbom",
    "signatures",
    "support_tier",
}
MINIMUM_OS_FIELDS = {"name", "version"}
ARTIFACT_FIELDS = {"media_type", "sha256", "size", "url"}
ARCHIVE_FIELDS = ARTIFACT_FIELDS | {"format"}
SIGNATURE_FIELDS = {"identity", "issuer", "scheme", "url"}
MANIFEST_VERIFICATION_FIELDS = {"bundle_url", "identity", "issuer", "scheme"}
MAXIMUM_DOCUMENT_BYTES = 4 * 1024 * 1024
MAXIMUM_ARTIFACT_BYTES = 2**31
SIGSTORE_ISSUER = "https://token.actions.githubusercontent.com"
SIGSTORE_IDENTITY = (
    "https://github.com/robo9-cloud/machlet-release-control/"
    ".github/workflows/sign-release.yml@refs/heads/main"
)


class ManifestError(ValueError):
    """A sanitized update-manifest validation failure."""


def reject_duplicate_keys(pairs: Sequence[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"JSON contains duplicate key {key!r}")
        result[key] = value
    return result


def load_json(path: Path, description: str) -> tuple[object, bytes]:
    try:
        if not path.is_file() or path.is_symlink():
            raise ManifestError(f"{description} must be a regular file")
        size = path.stat().st_size
        if not 1 <= size <= MAXIMUM_DOCUMENT_BYTES:
            raise ManifestError(f"{description} size is outside policy")
        content = path.read_bytes()
        if len(content) != size:
            raise ManifestError(f"{description} changed while it was read")
        document = json.loads(
            content.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
        return document, content
    except ManifestError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ManifestError(f"cannot load {description}") from error


def require_mapping(value: object, description: str) -> Mapping[str, object]:
    if not isinstance(value, dict):
        raise ManifestError(f"{description} must be an object")
    return value


def require_list(value: object, description: str) -> list[object]:
    if not isinstance(value, list):
        raise ManifestError(f"{description} must be an array")
    return value


def require_fields(
    value: Mapping[str, object], expected: set[str], description: str, mode: str
) -> None:
    actual = set(value)
    missing = expected - actual
    if missing:
        raise ManifestError(f"{description} is missing required fields")
    if mode == "producer" and actual != expected:
        raise ManifestError(f"{description} contains unknown producer fields")


def require_text(value: object, description: str, maximum: int = 1024) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        raise ManifestError(f"{description} must be a bounded non-empty string")
    if any(ord(character) < 0x20 for character in value):
        raise ManifestError(f"{description} contains control characters")
    return value


def validate_timestamp(value: object) -> str:
    timestamp = require_text(value, "release published_at", 32)
    if not timestamp.endswith("Z"):
        raise ManifestError("release published_at must be whole-second UTC RFC3339")
    try:
        parsed = datetime.datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError as error:
        raise ManifestError("release published_at is invalid") from error
    if parsed.tzinfo != datetime.timezone.utc or parsed.microsecond:
        raise ManifestError("release published_at must be whole-second UTC RFC3339")
    return timestamp


def validate_https_url(
    value: object, description: str, allow_placeholders: bool
) -> str:
    url = require_text(value, description, 2048)
    parsed = urllib.parse.urlsplit(url)
    hostname = parsed.hostname
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path.startswith("//")
        or "%" in parsed.path
        or "\\" in parsed.path
        or any(part in {".", ".."} for part in parsed.path.split("/"))
    ):
        raise ManifestError(f"{description} must be a canonical HTTPS URL")
    lower_hostname = hostname.lower()
    if lower_hostname == "localhost" or lower_hostname.endswith(
        (".local", ".internal", ".localhost")
    ):
        raise ManifestError(f"{description} must not use a local hostname")
    if lower_hostname.endswith((".invalid", ".example", ".test")):
        if not allow_placeholders:
            raise ManifestError(f"{description} contains a placeholder hostname")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not address.is_global:
            raise ManifestError(f"{description} must not use a private IP address")
    return url.rstrip("/")


def validate_artifact(
    raw: object,
    description: str,
    mode: str,
    allow_placeholders: bool,
    immutable_base_url: str,
    archive: bool = False,
) -> Mapping[str, object]:
    item = require_mapping(raw, description)
    require_fields(item, ARCHIVE_FIELDS if archive else ARTIFACT_FIELDS, description, mode)
    url = validate_https_url(item.get("url"), f"{description} URL", allow_placeholders)
    if not url.startswith(immutable_base_url + "/"):
        raise ManifestError(f"{description} URL is outside the immutable release base")
    digest = item.get("sha256")
    if not isinstance(digest, str) or not SHA256_PATTERN.fullmatch(digest):
        raise ManifestError(f"{description} SHA-256 is invalid")
    size = item.get("size")
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or not 1 <= size <= MAXIMUM_ARTIFACT_BYTES
    ):
        raise ManifestError(f"{description} size is outside policy")
    require_text(item.get("media_type"), f"{description} media type", 128)
    return item


def validate_signature(
    raw: object,
    description: str,
    mode: str,
    allow_placeholders: bool,
    immutable_base_url: str,
) -> str:
    item = require_mapping(raw, description)
    require_fields(item, SIGNATURE_FIELDS, description, mode)
    scheme = item.get("scheme")
    if scheme not in {
        "sigstore-keyless-v1",
        "authenticode-v1",
        "apple-notarization-v1",
    }:
        raise ManifestError(f"{description} scheme is unsupported")
    url = validate_https_url(item.get("url"), f"{description} URL", allow_placeholders)
    if not url.startswith(immutable_base_url + "/"):
        raise ManifestError(f"{description} URL is outside the immutable release base")
    issuer = require_text(item.get("issuer"), f"{description} issuer", 512)
    identity = require_text(item.get("identity"), f"{description} identity", 1024)
    if "*" in issuer or "*" in identity:
        raise ManifestError(f"{description} identity must not contain a wildcard")
    if scheme == "sigstore-keyless-v1" and (
        issuer != SIGSTORE_ISSUER or identity != SIGSTORE_IDENTITY
    ):
        raise ManifestError(f"{description} Sigstore publisher identity is not trusted")
    return str(scheme)


def validate_schema_contract(document: object) -> None:
    schema = require_mapping(document, "update-manifest schema")
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ManifestError("update-manifest schema must use JSON Schema 2020-12")
    if schema.get("additionalProperties") is not True:
        raise ManifestError("consumer schema must permit forward-compatible fields")
    required = schema.get("required")
    if not isinstance(required, list) or set(required) != TOP_FIELDS:
        raise ManifestError("update-manifest schema required fields changed")
    definitions = require_mapping(schema.get("$defs"), "update-manifest schema definitions")
    for name in (
        "release",
        "binaryTerms",
        "productMetadata",
        "minimumOs",
        "artifact",
        "archive",
        "signature",
        "platform",
        "manifestVerification",
    ):
        definition = require_mapping(definitions.get(name), f"schema definition {name}")
        if definition.get("additionalProperties") is not True and name != "archive":
            raise ManifestError(f"schema definition {name} must permit future fields")


def validate_manifest(
    document: object, mode: str, allow_placeholders: bool
) -> None:
    manifest = require_mapping(document, "update manifest")
    require_fields(manifest, TOP_FIELDS, "update manifest", mode)
    if manifest.get("schema_version") != 1 or manifest.get("product") != "machlet":
        raise ManifestError("update manifest schema or product is unsupported")
    if manifest.get("channel") not in {"preview", "stable"}:
        raise ManifestError("update manifest channel must be preview or stable")

    release = require_mapping(manifest.get("release"), "release")
    require_fields(release, RELEASE_FIELDS, "release", mode)
    release_id = release.get("id")
    commit = release.get("commit")
    if not isinstance(release_id, str) or not VERSION_PATTERN.fullmatch(release_id):
        raise ManifestError("release ID must use YYYY.MM.DD-COMMIT_ID")
    try:
        datetime.datetime.strptime(release_id[:10], "%Y.%m.%d")
    except ValueError as error:
        raise ManifestError("release ID contains an invalid date") from error
    if (
        not isinstance(commit, str)
        or not COMMIT_PATTERN.fullmatch(commit)
        or commit[:12] != release_id.rsplit("-", 1)[1]
    ):
        raise ManifestError("release commit does not match its ID")
    validate_timestamp(release.get("published_at"))
    immutable_base_url = validate_https_url(
        release.get("immutable_base_url"),
        "immutable release base URL",
        allow_placeholders,
    )
    if not urllib.parse.urlsplit(immutable_base_url).path.endswith(
        "/releases/" + release_id
    ):
        raise ManifestError("immutable release base URL does not match the release ID")

    terms = require_mapping(manifest.get("binary_terms"), "binary terms")
    require_fields(terms, TERMS_FIELDS, "binary terms", mode)
    if not re.fullmatch(
        r"[A-Za-z0-9._-]{1,64}", require_text(terms.get("version"), "terms version", 64)
    ):
        raise ManifestError("binary terms version is invalid")
    validate_https_url(terms.get("url"), "binary terms URL", allow_placeholders)

    product_metadata = require_mapping(
        manifest.get("product_metadata"), "product metadata"
    )
    require_fields(
        product_metadata,
        PRODUCT_METADATA_FIELDS,
        "product metadata",
        mode,
    )
    validate_https_url(
        product_metadata.get("homepage_url"),
        "product homepage URL",
        allow_placeholders,
    )
    validate_https_url(
        product_metadata.get("support_url"),
        "product support URL",
        allow_placeholders,
    )

    raw_platforms = require_list(manifest.get("platforms"), "platforms")
    if len(raw_platforms) != len(EXPECTED_PLATFORMS):
        raise ManifestError("update manifest must contain exactly six platforms")
    seen_platforms: set[tuple[str, str]] = set()
    for index, raw_platform in enumerate(raw_platforms):
        description = f"platform {index}"
        platform = require_mapping(raw_platform, description)
        require_fields(platform, PLATFORM_FIELDS, description, mode)
        operating_system = platform.get("os")
        architecture = platform.get("arch")
        key = (str(operating_system), str(architecture))
        if key not in EXPECTED_PLATFORMS or key in seen_platforms:
            raise ManifestError("platform set is unsupported or duplicated")
        seen_platforms.add(key)
        if platform.get("support_tier") not in {"tier-1", "preview"}:
            raise ManifestError(f"{description} support tier is invalid")
        minimum_os = require_mapping(platform.get("minimum_os"), f"{description} minimum OS")
        require_fields(minimum_os, MINIMUM_OS_FIELDS, f"{description} minimum OS", mode)
        require_text(minimum_os.get("name"), f"{description} minimum OS name", 64)
        minimum_version = require_text(
            minimum_os.get("version"), f"{description} minimum OS version", 64
        )
        if not allow_placeholders and minimum_version == "qualification-pending":
            raise ManifestError(f"{description} minimum OS qualification is incomplete")

        archive = validate_artifact(
            platform.get("archive"),
            f"{description} archive",
            mode,
            allow_placeholders,
            immutable_base_url,
            archive=True,
        )
        expected_format = "zip" if operating_system in {"darwin", "windows"} else "tar.gz"
        expected_media = "application/zip" if expected_format == "zip" else "application/gzip"
        if archive.get("format") != expected_format or archive.get("media_type") != expected_media:
            raise ManifestError(f"{description} archive format or media type is invalid")
        extension = "zip" if expected_format == "zip" else "tar.gz"
        expected_archive = (
            f"machlet_{release_id}_{operating_system}_{architecture}.{extension}"
        )
        if urllib.parse.urlsplit(str(archive["url"])).path.rsplit("/", 1)[-1] != expected_archive:
            raise ManifestError(f"{description} archive name is invalid")

        sbom = validate_artifact(
            platform.get("sbom"),
            f"{description} SBOM",
            mode,
            allow_placeholders,
            immutable_base_url,
        )
        expected_sbom = f"machlet_{release_id}_{operating_system}_{architecture}.cdx.json"
        if (
            sbom.get("media_type") != "application/json"
            or urllib.parse.urlsplit(str(sbom["url"])).path.rsplit("/", 1)[-1]
            != expected_sbom
        ):
            raise ManifestError(f"{description} SBOM contract is invalid")
        notices = validate_artifact(
            platform.get("notices"),
            f"{description} notices",
            mode,
            allow_placeholders,
            immutable_base_url,
        )
        if (
            notices.get("media_type") != "text/plain; charset=utf-8"
            or urllib.parse.urlsplit(str(notices["url"])).path.rsplit("/", 1)[-1]
            != "THIRD-PARTY-NOTICES.txt"
        ):
            raise ManifestError(f"{description} notices contract is invalid")

        raw_signatures = require_list(platform.get("signatures"), f"{description} signatures")
        schemes = {
            validate_signature(
                item,
                f"{description} signature",
                mode,
                allow_placeholders,
                immutable_base_url,
            )
            for item in raw_signatures
        }
        if len(schemes) != len(raw_signatures):
            raise ManifestError(f"{description} signature schemes are duplicated")
        expected_schemes = {"sigstore-keyless-v1"}
        if operating_system == "windows":
            expected_schemes.add("authenticode-v1")
        elif operating_system == "darwin":
            expected_schemes.add("apple-notarization-v1")
        if schemes != expected_schemes:
            raise ManifestError(f"{description} signature set is incomplete")
    if seen_platforms != EXPECTED_PLATFORMS:
        raise ManifestError("update manifest platform coverage is incomplete")

    verification = require_mapping(
        manifest.get("manifest_verification"), "manifest verification"
    )
    require_fields(
        verification,
        MANIFEST_VERIFICATION_FIELDS,
        "manifest verification",
        mode,
    )
    if verification.get("scheme") != "sigstore-keyless-v1":
        raise ManifestError("manifest verification must use Sigstore keyless v1")
    bundle_url = validate_https_url(
        verification.get("bundle_url"),
        "manifest verification bundle URL",
        allow_placeholders,
    )
    if bundle_url != immutable_base_url + "/update-manifest.json.sigstore.json":
        raise ManifestError("manifest verification bundle URL is not immutable or canonical")
    issuer = require_text(
        verification.get("issuer"), "manifest verification issuer", 512
    )
    identity = require_text(
        verification.get("identity"), "manifest verification identity", 1024
    )
    if issuer != SIGSTORE_ISSUER or identity != SIGSTORE_IDENTITY:
        raise ManifestError("manifest verification publisher identity is not trusted")


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--schema", required=True, type=Path)
    parser.add_argument("--mode", choices=("producer", "consumer"), default="producer")
    parser.add_argument("--allow-placeholder-urls", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        schema, _ = load_json(args.schema, "update-manifest schema")
        manifest, _ = load_json(args.manifest, "update manifest")
        validate_schema_contract(schema)
        validate_manifest(manifest, args.mode, args.allow_placeholder_urls)
    except ManifestError as error:
        print(f"update-manifest validation: {error}", file=sys.stderr)
        return 1
    print(f"update-manifest validation passed ({args.mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
