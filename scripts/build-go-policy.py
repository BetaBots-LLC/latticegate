#!/usr/bin/env python3
"""Generates go/policy/profiles.json from crates/policy/profiles/*.toml, the
one source of truth for the built-in policy profiles.

The Rust crate latticegate-policy embeds the TOML files; the Go module has
no TOML reader in its standard library and no dependencies, so it embeds
this JSON copy (go/policy/policy.go, //go:embed) and runs the same decision
engine over it. Its tests compare every decision with the generated table
of docs/profiles.md. A profile changed in TOML reaches Go after running this
script; CI fails until it is run (--check).

The TOML is checked for the members this script knows: a member it does
not know (a new rule in the profile schema) is an error, so that the Go
engine cannot silently ignore a rule. The rules are copied as they are
(names, dates as YYYY-MM-DD, basis ids); basis entries keep their source,
URL and note, which decisions cite.

Usage:
  python3 scripts/build-go-policy.py           write go/policy/profiles.json
  python3 scripts/build-go-policy.py --check   exit 1 if it is out of date

Python 3.11 or later (tomllib). Standard library only. The output depends
only on the TOML files.
"""
import datetime
import json
import os
import sys

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 and earlier
    sys.exit("build-go-policy.py needs Python 3.11 or later (tomllib); run it with a newer python3")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE_DIR = "crates/policy/profiles"
OUTPUT = "go/policy/profiles.json"

# crates/policy/src/profile.rs, BUILTIN_NAMES, in its order.
BUILTIN = ["cnsa2-strict", "cnsa2-transitional", "nist-default", "eu-hybrid", "pq-web", "compat"]

TOP = {"schema", "name", "title", "status", "revised", "audience", "description", "basis",
       "key_establishment", "signatures", "tokens", "tls"}
BASIS = {"id", "source", "url", "note"}
ALLOWED = {"algorithm", "basis"}
RULE = {"value", "basis"}
KE = {"allowed", "transitional", "unlisted_basis"}
KE_TRANSITIONAL = {"algorithms", "deprecated_after", "disallowed_after", "note", "basis"}
SIG = {"allowed", "default", "prehash", "composite", "rsa_min_modulus_bits", "transitional", "detached",
       "unlisted_basis"}
SIG_TRANSITIONAL = {"algorithms", "use", "deprecated_after", "disallowed_after", "note", "basis"}
DETACHED = {"algorithms", "use", "note", "basis"}
TOKENS = {"max_token_bytes", "cookie"}
TLS = {"min_version"}


class ProfileError(Exception):
    pass


def keys(where, table, known, required=()):
    if not isinstance(table, dict):
        raise ProfileError(f"{where} is not a table")
    unknown = sorted(set(table) - known)
    if unknown:
        raise ProfileError(
            f"{where} has {', '.join(unknown)}, which this script does not know; teach it (and the Go engine in "
            "go/policy) the new rule before generating")
    missing = [name for name in required if name not in table]
    if missing:
        raise ProfileError(f"{where} lacks {', '.join(missing)}")


def date(where, value):
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, str):
        datetime.date.fromisoformat(value)
        return value
    raise ProfileError(f"{where} is not a date")


def strings(where, value):
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ProfileError(f"{where} is not a list of strings")
    return list(value)


def rule(where, value):
    keys(where, value, RULE, ("value",))
    return {"value": value["value"], "basis": strings(f"{where}.basis", value.get("basis", []))}


def allowed(where, entries):
    out = []
    for i, entry in enumerate(entries):
        keys(f"{where}[{i}]", entry, ALLOWED, ("algorithm",))
        out.append({"algorithm": entry["algorithm"], "basis": strings(f"{where}[{i}].basis", entry.get("basis", []))})
    return out


def convert(name, text):
    profile = tomllib.loads(text)
    keys(name, profile, TOP, ("schema", "name", "signatures", "key_establishment", "tls"))
    if profile["schema"] != 1:
        raise ProfileError(f"{name}: schema {profile['schema']!r}; this script knows schema 1")
    if profile["name"] != name:
        raise ProfileError(f"{name}.toml names itself {profile['name']!r}")
    basis = []
    for i, entry in enumerate(profile.get("basis", [])):
        keys(f"{name}.basis[{i}]", entry, BASIS, ("id", "source"))
        basis.append({key: entry.get(key, "") for key in ("id", "source", "url", "note")})

    ke = profile["key_establishment"]
    keys(f"{name}.key_establishment", ke, KE, ("allowed",))
    ke_transitional = []
    for i, group in enumerate(ke.get("transitional", [])):
        where = f"{name}.key_establishment.transitional[{i}]"
        keys(where, group, KE_TRANSITIONAL, ("algorithms", "deprecated_after", "disallowed_after"))
        ke_transitional.append({
            "algorithms": strings(f"{where}.algorithms", group["algorithms"]),
            "use": "sign-and-verify",
            "deprecated_after": date(f"{where}.deprecated_after", group["deprecated_after"]),
            "disallowed_after": date(f"{where}.disallowed_after", group["disallowed_after"]),
            "basis": strings(f"{where}.basis", group.get("basis", [])),
        })

    sig = profile["signatures"]
    keys(f"{name}.signatures", sig, SIG, ("allowed", "default", "prehash", "composite"))
    sig_transitional = []
    for i, group in enumerate(sig.get("transitional", [])):
        where = f"{name}.signatures.transitional[{i}]"
        keys(where, group, SIG_TRANSITIONAL, ("algorithms", "use", "deprecated_after", "disallowed_after"))
        if group["use"] not in ("sign-and-verify", "verify-only"):
            raise ProfileError(f"{where}.use is {group['use']!r}")
        sig_transitional.append({
            "algorithms": strings(f"{where}.algorithms", group["algorithms"]),
            "use": group["use"],
            "deprecated_after": date(f"{where}.deprecated_after", group["deprecated_after"]),
            "disallowed_after": date(f"{where}.disallowed_after", group["disallowed_after"]),
            "basis": strings(f"{where}.basis", group.get("basis", [])),
        })
    detached = []
    for i, group in enumerate(sig.get("detached", [])):
        where = f"{name}.signatures.detached[{i}]"
        keys(where, group, DETACHED, ("algorithms", "use"))
        if group["use"] not in ("sign-and-verify", "verify-only", "none"):
            raise ProfileError(f"{where}.use is {group['use']!r}")
        detached.append({
            "algorithms": strings(f"{where}.algorithms", group["algorithms"]),
            "use": group["use"],
            "basis": strings(f"{where}.basis", group.get("basis", [])),
        })
    signatures = {
        "allowed": allowed(f"{name}.signatures.allowed", sig["allowed"]),
        "default": rule(f"{name}.signatures.default", sig["default"]),
        "prehash": rule(f"{name}.signatures.prehash", sig["prehash"]),
        "composite": rule(f"{name}.signatures.composite", sig["composite"]),
        "transitional": sig_transitional,
        "detached": detached,
        "unlisted_basis": strings(f"{name}.signatures.unlisted_basis", sig.get("unlisted_basis", [])),
    }
    if "rsa_min_modulus_bits" in sig:
        signatures["rsa_min_modulus_bits"] = rule(f"{name}.signatures.rsa_min_modulus_bits", sig["rsa_min_modulus_bits"])

    tokens = profile.get("tokens", {})
    keys(f"{name}.tokens", tokens, TOKENS)
    tls = profile["tls"]
    keys(f"{name}.tls", tls, TLS, ("min_version",))
    return {
        "name": profile["name"],
        "title": profile.get("title", ""),
        "status": profile.get("status", ""),
        "revised": date(f"{name}.revised", profile.get("revised", "1970-01-01")),
        "basis": basis,
        "key_establishment": {
            "allowed": allowed(f"{name}.key_establishment.allowed", ke["allowed"]),
            "transitional": ke_transitional,
            "unlisted_basis": strings(f"{name}.key_establishment.unlisted_basis", ke.get("unlisted_basis", [])),
        },
        "signatures": signatures,
        "tokens": {key: rule(f"{name}.tokens.{key}", value) for key, value in tokens.items()},
        "tls": {"min_version": rule(f"{name}.tls.min_version", tls["min_version"])},
    }


def build():
    found = sorted(entry[:-5] for entry in os.listdir(os.path.join(ROOT, SOURCE_DIR)) if entry.endswith(".toml"))
    if found != sorted(BUILTIN):
        raise ProfileError(f"{SOURCE_DIR} holds {found}; this script knows {BUILTIN} (update BUILTIN)")
    profiles = []
    for name in BUILTIN:
        with open(os.path.join(ROOT, SOURCE_DIR, f"{name}.toml"), encoding="utf-8") as handle:
            profiles.append(convert(name, handle.read()))
    document = {
        "generated": "by scripts/build-go-policy.py from crates/policy/profiles/*.toml; do not edit",
        "schema": 1,
        "profiles": profiles,
    }
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        text = build()
    except (ProfileError, ValueError) as error:
        print(f"build-go-policy.py: {error}", file=sys.stderr)
        return 1
    path = os.path.join(ROOT, OUTPUT)
    if check:
        try:
            with open(path, encoding="utf-8") as handle:
                current = handle.read()
        except FileNotFoundError:
            current = None
        if current != text:
            print(f"{OUTPUT} is out of date with {SOURCE_DIR}; run python3 scripts/build-go-policy.py", file=sys.stderr)
            return 1
        print(f"{OUTPUT} is up to date ({len(BUILTIN)} profiles)")
        return 0
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print(f"wrote {OUTPUT} ({len(BUILTIN)} profiles)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
