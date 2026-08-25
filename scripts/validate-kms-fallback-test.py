#!/usr/bin/env python3
"""Negative tests for the disabled KMS break-glass policy."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("validate-kms-fallback.py")
SPEC = importlib.util.spec_from_file_location("validate_kms_fallback", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class KMSFallbackPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.configuration = json.loads(MODULE.CONFIGURATION.read_text(encoding="utf-8"))
        cls.template = MODULE.TEMPLATE.read_text(encoding="utf-8")

    def test_disabled_exact_policy_is_accepted(self) -> None:
        self.assertEqual(MODULE.validate(self.configuration, self.template), [])

    def test_early_activation_is_rejected(self) -> None:
        configuration = dict(self.configuration)
        configuration["status"] = "enabled"
        configuration["public_key_fingerprint_sha256"] = "f" * 64
        self.assertTrue(MODULE.validate(configuration, self.template))

    def test_alternate_workflow_and_broad_key_authority_are_rejected(self) -> None:
        template = self.template.replace("sign-kms-fallback.yml", "other.yml")
        template = template.replace("- kms:Sign", "- kms:Sign\n                  - kms:Decrypt")
        failures = MODULE.validate(self.configuration, template)
        self.assertTrue(any("workflow" in failure for failure in failures))
        self.assertTrue(any("kms:Decrypt" in failure for failure in failures))


if __name__ == "__main__":
    unittest.main(verbosity=2)
