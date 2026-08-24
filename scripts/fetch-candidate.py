#!/usr/bin/env python3
"""Download a bounded candidate from a public HTTPS origin without redirects."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import socket
import ssl
import sys
import urllib.parse
from pathlib import Path


MAXIMUM_CANDIDATE_BYTES = 2 * 1024 * 1024 * 1024


class FetchError(ValueError):
    """A sanitized candidate download failure."""


def resolve_url(value: str) -> tuple[urllib.parse.SplitResult, tuple[str, ...]]:
    parsed = urllib.parse.urlsplit(value)
    hostname = parsed.hostname
    try:
        port = parsed.port
    except ValueError as error:
        raise FetchError("candidate URL contains an invalid port") from error
    if (
        parsed.scheme != "https"
        or not hostname
        or port not in {None, 443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or hostname.lower().endswith((".local", ".internal", ".localhost"))
        or hostname.lower() == "localhost"
    ):
        raise FetchError("candidate URL must be a public credential-free HTTPS URL")
    try:
        addresses = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise FetchError("candidate hostname cannot be resolved") from error
    if not addresses:
        raise FetchError("candidate hostname has no addresses")
    resolved: list[str] = []
    for address in addresses:
        try:
            candidate = ipaddress.ip_address(address[4][0])
        except ValueError as error:
            raise FetchError("candidate hostname resolved to an invalid address") from error
        if not candidate.is_global:
            raise FetchError("candidate hostname resolved to a non-public address")
        normalized = str(candidate)
        if normalized not in resolved:
            resolved.append(normalized)
    return parsed, tuple(resolved)


def validate_url(value: str) -> str:
    resolve_url(value)
    return value


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS connection pinned to a policy-validated address."""

    def __init__(self, hostname: str, address: str, context: ssl.SSLContext):
        super().__init__(hostname, port=443, timeout=60, context=context)
        self.address = address

    def connect(self) -> None:
        try:
            plain = socket.create_connection((self.address, 443), self.timeout)
            self.sock = self._context.wrap_socket(plain, server_hostname=self.host)
        except Exception:
            if "plain" in locals():
                plain.close()
            raise


def fetch(url: str, destination: Path) -> str:
    parsed, addresses = resolve_url(url)
    if destination.exists():
        raise FetchError("candidate destination already exists")
    request_path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    last_error: Exception | None = None
    for address in addresses:
        connection = PinnedHTTPSConnection(
            parsed.hostname or "", address, ssl.create_default_context()
        )
        digest = hashlib.sha256()
        size = 0
        try:
            connection.request(
                "GET",
                request_path,
                headers={
                    "Accept": "application/octet-stream",
                    "Host": parsed.hostname or "",
                    "User-Agent": "machlet-release-control/1",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise FetchError("candidate origin returned an unexpected status")
            content_length = response.getheader("Content-Length")
            if content_length is not None:
                try:
                    declared = int(content_length)
                except ValueError as error:
                    raise FetchError("candidate origin returned an invalid length") from error
                if not 1 <= declared <= MAXIMUM_CANDIDATE_BYTES:
                    raise FetchError("candidate declared size is outside policy")
            with destination.open("xb") as output:
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAXIMUM_CANDIDATE_BYTES:
                        raise FetchError("candidate download exceeds size policy")
                    digest.update(chunk)
                    output.write(chunk)
            break
        except FetchError:
            destination.unlink(missing_ok=True)
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as error:
            destination.unlink(missing_ok=True)
            last_error = error
        finally:
            connection.close()
    else:
        raise FetchError("candidate download failed") from last_error
    if size == 0:
        destination.unlink(missing_ok=True)
        raise FetchError("candidate download is empty")
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--expected-sha256", required=True)
    args = parser.parse_args()
    try:
        actual = fetch(args.url, args.output)
        if actual != args.expected_sha256:
            args.output.unlink(missing_ok=True)
            raise FetchError("candidate SHA-256 does not match")
    except (FetchError, OSError) as error:
        print(f"candidate download: {error}", file=sys.stderr)
        return 1
    print(f"candidate download passed: {actual}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
