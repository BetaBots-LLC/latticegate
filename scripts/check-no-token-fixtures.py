#!/usr/bin/env python3
"""Fails if a text file of the repository (tracked, or new and not ignored)
holds a compact JWS shaped like a real identity provider's token: three
dot-separated base64url segments, the first two encoded JSON objects, the
second with an `iss` on a provider's host (Microsoft Entra ID, Firebase,
Google, Amazon Cognito, Okta, Auth0, WorkOS, Supabase, Clerk).

Such a token is never a real credential here (tests sign throwaway tokens
with keys they make), but secret scanners, GitHub's push protection and
those of anyone who vendors a crate or a package, read it as a leaked one,
and a push or a dependency audit is then blocked. Store a test token's parts
instead, as the token-exchange case file does
(crates/tower/tests/exchange-cases/cases.json: header and payload as JSON
texts, the signature apart, put back together by the test's loader), or
build the token at run time.

Segments are found as the case file's tests find them: in a run of base64url
characters and dots, three consecutive segments whose second is an encoded
JSON object (base64url of UTF-8 JSON text, a byte order mark allowed) and
whose first is one too, or from one of its four-character boundaries on.

Usage: python3 scripts/check-no-token-fixtures.py   (exit status 1 on any finding)
Standard library only.
"""
import base64
import fnmatch
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Hosts of real identity providers' issuers (fnmatch patterns, lower case).
PROVIDER_HOSTS = [
    "login.microsoftonline.com",
    "sts.windows.net",
    "securetoken.google.com",
    "session.firebase.google.com",
    "accounts.google.com",
    "cognito-idp.*.amazonaws.com",
    "issuer-cognito-idp.*.amazonaws.com",
    "*.okta.com",
    "*.auth0.com",
    "api.workos.com",
    "*.supabase.co",
    "clerk.*",
    "*.clerk.accounts.dev",
]

RUN = re.compile(r"[A-Za-z0-9_.-]+")


def decode_object(segment):
    """The JSON object `segment` encodes, or None."""
    if not segment or len(segment) % 4 == 1 or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        return None
    try:
        data = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        text = data.decode("utf-8")
        if text.startswith("﻿"):
            text = text[1:]
        value = json.loads(text)
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


def looks_like_object(segment):
    return segment.startswith("eyJ") or decode_object(segment) is not None


def provider_host(payload):
    issuer = payload.get("iss")
    if not isinstance(issuer, str):
        return None
    match = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#:@]+)", issuer)
    host = (match.group(1) if match else issuer).lower()
    for pattern in PROVIDER_HOSTS:
        if fnmatch.fnmatchcase(host, pattern):
            return host
    return None


def findings(line):
    """(issuer host) for each provider-shaped token in `line`."""
    found = []
    for run in RUN.finditer(line):
        segments = run.group(0).split(".")
        for i in range(len(segments) - 2):
            first, second = segments[i], segments[i + 1]
            payload = decode_object(second)
            if payload is None:
                continue
            if not any(looks_like_object(first[start:]) for start in range(0, len(first), 4)):
                continue
            host = provider_host(payload)
            if host is not None:
                found.append(host)
    return found


def tracked_files():
    output = subprocess.run(
        # Tracked files, and new files not yet added (but not ignored ones),
        # so that a fixture is caught before it is committed: the Python
        # package (bindings/python/, which signs its test tokens at run time
        # and ignores its build output and environments), the Go module
        # (go/), the adapter cases (vectors/adapter-cases/) and everything else.
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout
    return [name for name in output.decode("utf-8").split("\0") if name]


def main():
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    problems = 0
    scanned = 0
    for name in tracked_files():
        path = os.path.join(ROOT, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except (UnicodeDecodeError, OSError):
            continue  # binary, or not readable as text
        scanned += 1
        if "." not in text:
            continue
        for number, line in enumerate(text.split("\n"), start=1):
            for host in findings(line):
                problems += 1
                print(
                    f"{name}:{number}: a compact JWS whose iss is on {host}, a real identity provider's host: "
                    "secret scanners read it as a leaked credential. Store the token's parts instead (header and "
                    "payload JSON texts and the signature, put back together at run time), as "
                    "crates/tower/tests/exchange-cases/cases.json does, or build the token when the test runs"
                )
    print(f"{scanned} text files scanned, {problems} provider-shaped token(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
