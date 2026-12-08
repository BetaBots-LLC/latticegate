---
title: What changes for you
---

# What changes for you

New to post-quantum signatures? When your API accepts ML-DSA access tokens
instead of RS256 or ES256 ones, the tokens and the keys get bigger. Nothing
else in your code changes.

## Why change

A large quantum computer would forge the RS256 and ES256 signatures in
today's access tokens. NIST deprecates those algorithms after 2030 and
disallows them after 2035 ([NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547);
as this project encodes it: [Policy profiles](profiles.md)), and on
3 December 2026 said it will soon publish a more aggressive timeline
([statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)).
ML-DSA is the signature standardised in
[FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
(August 2024); [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
(May 2026) puts it in JSON Web Tokens.

## What changes: size

| For 347 bytes of typical OpenID Connect claims | ES256 | ML-DSA-65, the default |
| --- | ---: | ---: |
| Signature | 64 B | 3,309 B |
| Public key | 64 B | 1,952 B |
| The token (JWT) | 657 B | 4,988 B |
| Fits in a 4,096-byte cookie | yes | **no** |

From the [token size table](../crates/jose/README.md#token-sizes), which a
test checks.

- **Tokens are more than seven times bigger.** Send them in the
  `Authorization` header, never in a cookie, and keep them on the server
  behind an opaque session cookie
  ([Keep the token on the server](recipes/server-side-session.md)).
  `latticegate doctor` and `policy.tokenBudget` check your limits
  ([Check whether tokens fit](recipes/token-size.md)).
- **Public keys are bigger,** so the JWK Set your API fetches is too. The
  private key you keep is a 32-byte seed
  ([Algorithms](../crates/latticegate/README.md#algorithms)).

## What stays the same

The `Authorization: Bearer` header; a JSON Web Token with the claims you
know (`iss`, `sub`, `aud`, `exp`, `scope`), whose header names `ML-DSA-65`
instead of `ES256`; the issuer's JWK Set at `/.well-known/jwks.json`; and
one middleware call in front of your routes, which answers every refused
request itself (400, 401 or 403, as RFC 6750 sets).

TLS, your identity provider's own tokens, third-party APIs, webhooks,
database encryption and SSH are not changed by this
([What stays classical](../skills/latticegate/SKILL.md#report-honestly)).
latticegate is experimental and has not been independently audited
([Compliance and claims](compliance.md)).

Next: [choose your stack](https://latticegate.dev/docs/start).
