#!/usr/bin/env python3
"""Validate that the KMS fallback is distinct, least-privilege, and disabled."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parents[1]
CONFIGURATION = ROOT / "trust" / "aws-kms-fallback.json"
TEMPLATE = ROOT / "infra" / "aws" / "kms-break-glass.yaml"


def validate(configuration: Mapping[str, object], template: str) -> list[str]:
    failures: list[str] = []
    required_configuration = {
        "activation_requirements",
        "audience",
        "environment",
        "key_spec",
        "public_key_fingerprint_sha256",
        "repository",
        "repository_id",
        "repository_owner_id",
        "schema_version",
        "scheme",
        "signing_algorithm",
        "status",
        "workflow_ref",
    }
    if set(configuration) != required_configuration:
        failures.append("KMS trust metadata fields changed")
    expected = {
        "audience": "sts.amazonaws.com",
        "environment": "production-signing",
        "key_spec": "ECC_NIST_P256",
        "repository": "robo9-cloud/machlet-release-control",
        "repository_id": "1345499976",
        "repository_owner_id": "98675582",
        "schema_version": 1,
        "scheme": "aws-kms-v1",
        "signing_algorithm": "ECDSA_SHA_256",
        "status": "disabled",
        "workflow_ref": (
            "robo9-cloud/machlet-release-control/.github/workflows/"
            "sign-kms-fallback.yml@refs/heads/main"
        ),
    }
    for key, value in expected.items():
        if configuration.get(key) != value:
            failures.append(f"KMS trust metadata {key} is not fail-closed")
    if configuration.get("public_key_fingerprint_sha256") is not None:
        failures.append("disabled KMS fallback must not claim an unpublished public key")
    required_template_tokens = (
        "DeletionPolicy: Retain",
        "UpdateReplacePolicy: Retain",
        "KeySpec: ECC_NIST_P256",
        "KeyUsage: SIGN_VERIFY",
        "token.actions.githubusercontent.com:aud: sts.amazonaws.com",
        "token.actions.githubusercontent.com:event_name: workflow_dispatch",
        "token.actions.githubusercontent.com:job_workflow_ref: robo9-cloud/machlet-release-control/.github/workflows/sign-kms-fallback.yml@refs/heads/main",
        "token.actions.githubusercontent.com:ref: refs/heads/main",
        "token.actions.githubusercontent.com:repository_id: !Ref ReleaseControlRepositoryId",
        "token.actions.githubusercontent.com:repository_owner_id: !Ref ReleaseControlOwnerId",
        "token.actions.githubusercontent.com:sub: !Sub repo:${ReleaseControlRepository}:environment:${ProductionEnvironment}",
        "- kms:DescribeKey",
        "- kms:GetPublicKey",
        "- kms:Sign",
        "Resource: !GetAtt SigningKey.Arn",
    )
    for token in required_template_tokens:
        if token not in template:
            failures.append(f"KMS template is missing exact policy token: {token}")
    for forbidden in (
        "kms:Create",
        "kms:Decrypt",
        "kms:Encrypt",
        "sts:AssumeRole\n",
        "pull_request",
        "self-hosted",
    ):
        if forbidden in template:
            failures.append(f"KMS template contains forbidden authority: {forbidden}")
    return failures


def main() -> int:
    try:
        configuration = json.loads(CONFIGURATION.read_text(encoding="utf-8"))
        template = TEMPLATE.read_text(encoding="utf-8")
    except (OSError, json.JSONDecodeError) as error:
        print(f"KMS fallback policy: cannot load configuration: {error}", file=sys.stderr)
        return 1
    if not isinstance(configuration, dict):
        print("KMS fallback policy: configuration must be an object", file=sys.stderr)
        return 1
    failures = validate(configuration, template)
    if failures:
        for failure in failures:
            print(f"KMS fallback policy: {failure}", file=sys.stderr)
        return 1
    print("KMS fallback policy passed (disabled)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
