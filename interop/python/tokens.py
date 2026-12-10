"""The Python package's side of the token interop of scripts/interop.sh:
tokens and JWKs cross between Python (the latticegate package, built from
bindings/python), Rust (../src/tokens.rs), Go (../go-tokens) and TypeScript
(../node/tokens.mjs) in every direction.

    python tokens.py emit CASES.json [N]        write keys and tokens: for each ML-DSA parameter set,
                                                N keys, a valid token per key and the mutations of it,
                                                each with the error code a verifier must give
    python tokens.py check CASES.json OUT.json  import another implementation's keys and verify its
                                                tokens; write what agreed

Formats latticegate-token-cases/v1 and latticegate-token-results/v1 (../README.md); the
matrix is printed by ../node/tokens.mjs. Exit status: 0 when everything agreed, 1 on any
disagreement (with OUT.json written), 2 on a usage or I/O error.
"""

import base64
import json
import platform
import sys
from datetime import UTC, datetime

import latticegate
from latticegate import LatticegateError, _core, jwk, jwt

CASES_FORMAT = "latticegate-token-cases/v1"
RESULTS_FORMAT = "latticegate-token-results/v1"
ISSUER = "https://tokens.interop.example"
AUDIENCE = "interop-api"
NOW = 1_767_225_600  # 2026-01-01T00:00:00Z
ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
NONE_HEADER = '{"alg":"none","typ":"at+jwt"}'
IMPLEMENTATION = f"python (latticegate {latticegate.__version__} PyPI package, CPython {platform.python_version()})"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64json(text: str) -> str:
    return b64(text.encode())


def compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def valid_claims(alg: str, i: int) -> dict[str, object]:
    return {
        "iss": ISSUER,
        "sub": f"user-{i}-{alg}",
        "aud": AUDIENCE,
        "iat": NOW,
        "exp": NOW + 300,
        "scope": "orders:read",
        "n": i,
        "name": 'ünïcødé ✓ "quoted" \\ /  ',
        "nested": {"list": [1, 2.5, True, None, {"deep": "x"}]},
    }


def emit(path: str, n: int) -> None:
    out: dict[str, object] = {
        "format": CASES_FORMAT,
        "producer": IMPLEMENTATION,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "now": NOW,
        "keys": [],
        "jwks": None,
        "tokens": [],
    }
    keys: list[object] = out["keys"]  # type: ignore[assignment]
    tokens: list[object] = out["tokens"]  # type: ignore[assignment]
    public_keys = []
    for ai, alg in enumerate(ALGORITHMS):
        other = ALGORITHMS[(ai + 1) % len(ALGORITHMS)]
        for i in range(n):
            private = jwk.generate(alg)
            public = jwk.to_public(private)
            thumbprint = jwk.thumbprint(public)
            keys.append(
                {
                    "algorithm": alg,
                    "private_jwk": json.loads(private.export_private_jwk()),
                    "public_jwk": public,
                    "thumbprint": thumbprint,
                }
            )
            public_keys.append(public)
            kid = public.get("kid", thumbprint)
            claims = valid_claims(alg, i)
            valid = jwt.sign(claims, private, type="at+jwt", current_time=NOW)

            def add(mutation: str, token: str, expect: str, sub: object = None) -> None:
                entry = {"algorithm": alg, "case": i, "mutation": mutation, "token": token, "expect": expect}
                if sub is not None:
                    entry["sub"] = sub
                tokens.append(entry)

            add("none", valid, "accept", claims["sub"])
            h, p, s = valid.split(".")
            signature = bytearray(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
            signature[-1] ^= 1
            add("signature: last byte flipped", f"{h}.{p}.{b64(bytes(signature))}", "ERR_JWT_SIGNATURE_INVALID")
            changed = {**valid_claims(alg, i), "sub": f"{claims['sub']}-x"}
            add("payload: sub changed, signature kept", f"{h}.{b64json(compact(changed))}.{s}", "ERR_JWT_SIGNATURE_INVALID")
            add(
                f"header: alg switched to {other}, signature kept",
                f"{b64json(compact({'alg': other, 'kid': kid, 'typ': 'at+jwt'}))}.{p}.{s}",
                "ERR_JWT_KEY_NOT_FOUND",
            )
            add(
                "header: alg none, signature removed",
                f"{b64json(NONE_HEADER)}.{p}.",
                "ERR_JWT_ALGORITHM_NOT_ALLOWED",
            )
            add(
                "header: kid unknown, signature kept",
                f"{b64json(compact({'alg': alg, 'kid': 'unknown', 'typ': 'at+jwt'}))}.{p}.{s}",
                "ERR_JWT_KEY_NOT_FOUND",
            )
            add("five parts (the shape of a JWE)", f"{valid}.a.b", "ERR_JWT_MALFORMED")
            add("signature: padding appended", f"{valid}=", "ERR_JWT_MALFORMED")
            add("longer than 16384 bytes", valid + "A" * 16384, "ERR_JWT_TOO_LARGE")

            def raw(header: str, payload: str, key: object = private) -> str:
                signing_input = f"{b64json(header)}.{b64json(payload)}"
                return f"{signing_input}.{b64(_core.sign_signing_input(key, signing_input.encode()))}"  # type: ignore[arg-type]

            plain = compact({"alg": alg, "kid": kid, "typ": "at+jwt"})
            base = f'"iss":{compact(ISSUER)},"sub":"user-{i}","aud":{compact(AUDIENCE)}'
            signed_cases = [
                ("signed: expired", plain, f'{{{base},"iat":{NOW - 1000},"exp":{NOW - 700}}}', "ERR_JWT_EXPIRED"),
                (
                    "signed: another audience",
                    plain,
                    f'{{"iss":{compact(ISSUER)},"sub":"u","aud":"other-api","exp":{NOW + 300}}}',
                    "ERR_JWT_AUDIENCE_MISMATCH",
                ),
                (
                    "signed: another issuer",
                    plain,
                    f'{{"iss":"https://other.example","sub":"u","aud":{compact(AUDIENCE)},"exp":{NOW + 300}}}',
                    "ERR_JWT_UNKNOWN_ISSUER",
                ),
                (
                    "signed: typ JWT",
                    compact({"alg": alg, "kid": kid, "typ": "JWT"}),
                    f'{{{base},"exp":{NOW + 300}}}',
                    "ERR_JWT_TYPE_MISMATCH",
                ),
                ("signed: a claim named twice", plain, f'{{{base},"sub":"admin","exp":{NOW + 300}}}', "ERR_JWT_MALFORMED"),
                ("signed: exp a string", plain, f'{{{base},"exp":"soon"}}', "ERR_JWT_INVALID_CLAIM"),
                ("signed: no exp", plain, f"{{{base}}}", "ERR_JWT_MISSING_CLAIM"),
                (
                    "signed: nbf in the future",
                    plain,
                    f'{{{base},"nbf":{NOW + 600},"exp":{NOW + 900}}}',
                    "ERR_JWT_NOT_YET_VALID",
                ),
                (
                    "signed: iat in the future",
                    plain,
                    f'{{{base},"iat":{NOW + 600},"exp":{NOW + 900}}}',
                    "ERR_JWT_ISSUED_IN_FUTURE",
                ),
                (
                    "signed: crit names an unknown extension",
                    compact({"alg": alg, "kid": kid, "typ": "at+jwt", "crit": ["x-ext"], "x-ext": 1}),
                    f'{{{base},"exp":{NOW + 300}}}',
                    "ERR_JWT_CRITICAL_HEADER",
                ),
                (
                    "signed: b64 false",
                    compact({"alg": alg, "kid": kid, "typ": "at+jwt", "crit": ["b64"], "b64": False}),
                    f'{{{base},"exp":{NOW + 300}}}',
                    "ERR_JWT_UNENCODED_PAYLOAD",
                ),
            ]
            for mutation, header, payload, expect in signed_cases:
                add(mutation, raw(header, payload), expect)
    out["jwks"] = jwk.key_set(public_keys)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(out, handle, indent=1, ensure_ascii=False)


def check(path: str, out: str) -> bool:
    with open(path, encoding="utf-8") as handle:
        file = json.load(handle)
    if file["format"] != CASES_FORMAT:
        raise ValueError(f"{path} has format {file['format']}, not {CASES_FORMAT}")
    rows: dict[str, dict[str, object]] = {}
    disagreements: list[str] = []

    def record(operation: str, ok: bool, why: str) -> None:
        row = rows.setdefault(operation, {"operation": operation, "agreed": 0, "disagreed": 0})
        if ok:
            row["agreed"] = int(row["agreed"]) + 1  # type: ignore[call-overload]
        else:
            row["disagreed"] = int(row["disagreed"]) + 1  # type: ignore[call-overload]
            disagreements.append(f"{operation}: {why}")

    for index, key in enumerate(file["keys"]):
        try:
            text, _alg, kid, thumbprint = _core.public_jwk(json.dumps(key["public_jwk"]))
            ok = thumbprint == key["thumbprint"] and kid == key["thumbprint"] and jwk.thumbprint(text) == thumbprint
            why = ""
        except LatticegateError as error:
            ok, why = False, f"key {index}: {error}"
        record("public JWK: imported, thumbprint is the producer's and the kid", ok, why)
        try:
            derived = jwk.to_public(jwk.load_private(key["private_jwk"]))["pub"]
            ok, why = derived == key["public_jwk"]["pub"], f"key {index}: another pub"
        except LatticegateError as error:
            ok, why = False, f"key {index}: {error}"
        record("private JWK: imported, the public key derived from its seed is pub", ok, why)
    try:
        imported = jwk.key_set(file["jwks"]["keys"])
        ok, why = len(imported["keys"]) == len(file["keys"]), "a key is missing"
    except LatticegateError as error:
        ok, why = False, str(error)
    record("JWK Set: every key imported", ok, why)
    at = datetime.fromtimestamp(file["now"], UTC)
    for token in file["tokens"]:
        label = f"{token['algorithm']} case {token['case']}, {token['mutation']}"
        try:
            verified = jwt.verify(
                token["token"],
                file["jwks"],
                algorithms=ALGORITHMS,
                issuer=file["issuer"],
                audience=file["audience"],
                typ="at+jwt",
                current_time=at,
            )
            result, code = verified, "accepted"
        except LatticegateError as error:
            result, code = None, error.code
        if token["expect"] == "accept":
            payload = token["token"].split(".")[1]
            sent = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            ok = (
                result is not None
                and result.claims["sub"] == token["sub"]
                and result.algorithm == token["algorithm"]
                and result.claims["name"] == sent["name"]
            )
            record("valid tokens: verified, claims as signed", ok, f"{label}: {code}")
            continue
        record(
            "mutated tokens: refused with the producer's code",
            code == token["expect"],
            f"{label}: got {code}, expected {token['expect']}",
        )
    results = {
        "format": RESULTS_FORMAT,
        "producer": file["producer"],
        "checker": IMPLEMENTATION,
        "rows": list(rows.values()),
        "disagreements": disagreements,
    }
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=1, ensure_ascii=False)
    for row in results["rows"]:  # type: ignore[union-attr]
        print(f"{row['operation']:<70} {row['agreed']} agreed, {row['disagreed']} disagreed")
    for line in disagreements:
        print(f"DISAGREED {line}")
    return not disagreements


def main(argv: list[str]) -> int:
    try:
        if argv[:1] == ["emit"] and len(argv) in (2, 3):
            n = int(argv[2]) if len(argv) == 3 else 4
            if n < 1:
                raise ValueError("N must be a positive integer")
            emit(argv[1], n)
            return 0
        if argv[:1] == ["check"] and len(argv) == 3:
            return 0 if check(argv[1], argv[2]) else 1
    except (OSError, ValueError, KeyError) as error:
        print(f"tokens.py: {error}", file=sys.stderr)
        return 2
    print("usage: python tokens.py emit CASES.json [N] | check CASES.json RESULTS.json", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
