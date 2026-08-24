#!/usr/bin/env python3
"""Negative tests for the public candidate downloader."""

from __future__ import annotations

import importlib.util
import hashlib
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("fetch-candidate.py")
SPEC = importlib.util.spec_from_file_location("fetch_candidate", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class CandidateURLTests(unittest.TestCase):
    @mock.patch.object(MODULE.socket, "getaddrinfo")
    def test_public_https_url_is_accepted(self, resolver: mock.Mock) -> None:
        resolver.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
        ]
        self.assertEqual(
            MODULE.validate_url("https://downloads.example.com/candidate.tar.gz"),
            "https://downloads.example.com/candidate.tar.gz",
        )

    def test_credentials_and_insecure_scheme_are_rejected(self) -> None:
        for value in (
            "http" + "://downloads.example.com/candidate.tar.gz",
            "https://user:password@downloads.example.com/candidate.tar.gz",
            "https://localhost/candidate.tar.gz",
            "https://build.internal/candidate.tar.gz",
            "https://downloads.example.com:bad/candidate.tar.gz",
        ):
            with self.subTest(value=value):
                with self.assertRaises(MODULE.FetchError):
                    MODULE.validate_url(value)

    @mock.patch.object(MODULE, "PinnedHTTPSConnection")
    @mock.patch.object(MODULE, "resolve_url")
    def test_fetch_connects_to_the_validated_address(
        self, resolver: mock.Mock, connection_type: mock.Mock
    ) -> None:
        resolver.return_value = (
            MODULE.urllib.parse.urlsplit(
                "https://downloads.example.com/candidate.tar.gz"
            ),
            ("8.8.8.8",),
        )
        response = mock.Mock(status=200)
        response.getheader.return_value = "5"
        response.read.side_effect = [b"bytes", b""]
        connection_type.return_value.getresponse.return_value = response
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "candidate.tar.gz"
            self.assertEqual(
                MODULE.fetch(
                    "https://downloads.example.com/candidate.tar.gz", destination
                ),
                hashlib.sha256(b"bytes").hexdigest(),
            )
            self.assertEqual(destination.read_bytes(), b"bytes")
        connection_type.assert_called_once()
        self.assertEqual(connection_type.call_args.args[0:2], ("downloads.example.com", "8.8.8.8"))

    @mock.patch.object(MODULE.socket, "getaddrinfo")
    def test_non_public_dns_answer_is_rejected(self, resolver: mock.Mock) -> None:
        resolver.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ]
        with self.assertRaisesRegex(MODULE.FetchError, "non-public"):
            MODULE.validate_url("https://downloads.example.com/candidate.tar.gz")


if __name__ == "__main__":
    unittest.main(verbosity=2)
