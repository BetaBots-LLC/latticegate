---
title: Policy profiles
status: living document
date: 2026-12-04
---

# Policy profiles

A **profile** is a named, versioned file that says which algorithms may be
used for what, and until when, with a citation for every rule. Application
teams adopt a profile instead of hand-picking algorithms. The same files drive
the Rust API ([`latticegate-policy`](../crates/policy)), and will drive the
command-line tool, the npm package and the gateway.

> [!warning] What adopting a profile does not do
> The profiles are **this project's reading** of published guidance. Adopting
> one does not make a product compliant with, approved under, or certified
> against any of the documents it cites. In particular, `cnsa2-strict` does
> not make anything "CNSA 2.0 compliant" or NSA-approved: NSA says national
> security systems are compliant only when CNSA 2.0 algorithms are used "in an
> NSA-approved manner, such as when validated against an appropriate NIAP
> Protection Profile", and that its guidance "shall not be used for
> advertising or product endorsement purposes". See
> [compliance.md](compliance.md) for what this project may claim about
> itself.

## Choosing a profile

| Profile | Use it when | Status |
| --- | --- | --- |
| [`cnsa2-strict`](../crates/policy/profiles/cnsa2-strict.toml) | You build for U.S. national security systems and can run the CNSA 2.0 public-key algorithms only. | provisional |
| [`cnsa2-transitional`](../crates/policy/profiles/cnsa2-transitional.toml) | You migrate an existing national-security deployment and need a defined interim posture. | provisional |
| [`nist-default`](../crates/policy/profiles/nist-default.toml) | You follow U.S. civilian federal direction (NIST IR 8547, OMB M-26-15). | provisional |
| [`eu-hybrid`](../crates/policy/profiles/eu-hybrid.toml) | You follow BSI, ANSSI or the EU roadmap, which recommend or require hybrids. | experimental |
| [`pq-web`](../crates/policy/profiles/pq-web.toml) | You run an ordinary web product with no regulator, on a new deployment or at the end of a migration. | provisional |
| [`compat`](../crates/policy/profiles/compat.toml) | You run an existing web product and want to turn on post-quantum algorithms without breaking current clients. | provisional |

**Status** says how settled a profile is. *Stable* means every source is
final. *Provisional* means at least one source is a draft or has been
announced to change: NSA's TLS profile and the pure ML-KEM TLS groups are
Internet-Drafts, X-Wing is an Internet-Draft, and NIST announced on
2026-12-03 that a "more aggressive" deprecation timeline is coming. No
built-in profile is stable today. *Experimental* means the profile cannot yet
express the position it represents.

### `cnsa2-strict`

ML-KEM-1024 and ML-DSA-87 only: no hybrids, no HashML-DSA, no composite
signatures, nothing classical, TLS 1.3 only. It mirrors NSA's TLS 1.3 profile
draft (draft-becker-cnsa2-tls-profile-06), which says "Any algorithm other than
ML-KEM-1024 offered by the client MUST NOT be accepted", and the CNSA 2.0 FAQ
v2.2. It covers algorithm choice, tokens and the TLS version, not the
symmetric suite, cipher suites, firmware signing or certificate profiles.

### `cnsa2-transitional`

The interim posture of NSA's December 2026 advisory (PP-26-4956): CNSA 2.0
first, a hybrid key exchange only where one is needed, and the CNSA 1.0
algorithms (P-384; RSA of at least 3072 bits) tolerated during the
transition. The advisory says "If needing a hybrid key exchange, configure
according to IETF RFC 10024 specifications" and **names no group**. This
profile picks `SecP384r1MLKEM1024` because it is the only RFC 10024 group whose
components are both CNSA-suite algorithms; that is this project's inference. A
secondary report says NIAP TD1069 does not treat that group as CNSA 2.0
compliant; the NIAP text could not be read, so this is unverified. The profile
never allows X25519- or P-256-based hybrids: the same advisory lists "elliptic
curves other than P-384 or P-521" and EdDSA as not approved. **It is not itself
"CNSA 2.0 compliant"**: the FAQ says only the hybrid NSA identifies is
considered compliant, and NSA's TLS draft accepts ML-KEM-1024 alone.

> [!warning] The cnsa2-transitional dates are derived
> NSA's FAQ sets program milestones for acquisitions and equipment, not
> algorithm cut-off dates. This profile maps them onto algorithms: classical
> algorithms warn from 2027-01-01 (new NSS acquisitions must be CNSA 2.0
> compliant), classical key establishment is rejected after 2030-12-31
> (equipment that cannot support CNSA 2.0 is phased out and encryption is to
> be "broadly QR by default"), and classical signatures after 2031-12-31
> ("CNSA 2.0 algorithms are mandated"). NSA's earlier per-product-category
> table gave web servers and cloud services until 2033 for exclusive CNSA 2.0
> use; it could not be confirmed in FAQ v2.2 and is not used. Have someone
> with NSS accreditation experience review these dates.

### `nist-default`

`X25519MLKEM768` first (the hybrid OMB M-26-15 uses as its example), the other
RFC 10024 hybrids and ML-KEM-768/1024 after it, ML-DSA-44/65/87 with ML-DSA-65
as the default for new keys, and classical algorithms on NIST IR 8547's
schedule. It does not encode the earlier deadlines M-26-15 and EO 14412 set for
high-value assets and high-impact systems (key establishment by 2030-12-31,
signatures by 2031-12-31). Plain X25519 is not a NIST-approved scheme, so it is
tolerated only inside the hybrid. The TLS floor is 1.2, as NIST SP 800-52 Rev.
2 still recommends (NIST has announced that its revision will make TLS 1.2 a
"may"). M-26-15 requires agencies to *support* TLS 1.3 by 2030-01-02; the floor
does not model that deadline.

### `eu-hybrid`

Hybrid key establishment only: `SecP384r1MLKEM1024` first (category 5, as
ANSSI prefers), then `SecP256r1MLKEM768`, then `X25519MLKEM768`. ML-DSA-87 or
-65 for signatures (BSI recommends no ML-DSA-44), and RSA-PSS of at least 3000
bits until the end of 2035. **Experimental**: BSI "recommends the use of a
quantum-safe signature scheme only in combination with a classic signature
scheme", and ANSSI's 2023 follow-up says end products that include
post-quantum mitigation "shall implement hybridation". That calls for
composite signatures, which latticegate does not implement yet; the profile
permits composites but lists none.

BSI's TLS guideline, TR-02102-2 (version 2026-01, which predates RFC 10024),
recommends the NIST curves and Brainpool for TLS 1.3 key exchange, not X25519.
It says only that BSI *intends* to recommend `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` once their RFC is adopted, and it does not name
`X25519MLKEM768`. That group is listed last on the strength of RFC 10024 and
the EU roadmap's call for standardised hybrids, because it is the one most
clients offer. If you follow BSI strictly, remove it. Token signatures fall
under the general guideline TR-02102-1, whose Table B.3 recommends Brainpool
curves only. JOSE defines ECDSA and EdDSA only on other curves, so they are not
tolerated, even though TR-02102-2 recommends ECDSA on NIST curves inside TLS.

### `pq-web`

The project's opinionated default for ordinary web products: hybrid key
exchange, X-Wing or ML-KEM at the application layer, ML-DSA-65 (default) or
ML-DSA-44 tokens, TLS 1.3, nothing classical. Signed tokens never go in
cookies; use an opaque session reference. NIST IR 8547 §4.1.3 says approved
symmetric primitives with at least 128-bit classical security are believed to
meet category 1; on that basis this project treats HMAC-protected sessions
with 256-bit keys as quantum-safe (the section does not name HMAC). An
ML-DSA-65 JWT (about 5 KB) also exceeds the 4096-byte cookie floor of RFC
6265.

### `compat`

Everything `pq-web` allows, plus the classical algorithms an existing
deployment already uses, tolerated with deprecation warnings on NIST IR 8547's
schedule. It is a first step, not an end state: until a classical algorithm is
rejected, an attacker with a quantum computer can still forge it.

## Comparison

Generated from the profile files; a test fails if this table is stale.

<!-- generated:comparison:start -->
| | `cnsa2-strict` | `cnsa2-transitional` | `nist-default` | `eu-hybrid` | `pq-web` | `compat` |
| --- | --- | --- | --- | --- | --- | --- |
| Status | provisional | provisional | provisional | experimental | provisional | provisional |
| Key establishment, in order of preference | `MLKEM1024`, `ML-KEM-1024` | `MLKEM1024`, `SecP384r1MLKEM1024`, `ML-KEM-1024` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`, `ML-KEM-768`, `ML-KEM-1024` | `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `X25519MLKEM768` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X-Wing`, `ML-KEM-768`, `ML-KEM-1024` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X-Wing`, `ML-KEM-768`, `ML-KEM-1024` |
| Classical key establishment tolerated | none | `secp384r1` (deprecated after 2026-12-31, disallowed after 2030-12-31) | `secp256r1`, `secp384r1`, `secp521r1` (deprecated after 2030-12-31, disallowed after 2035-12-31) | none | none | `x25519`, `secp256r1`, `secp384r1`, `secp521r1` (deprecated after 2030-12-31, disallowed after 2035-12-31) |
| Signatures | `ML-DSA-87` | `ML-DSA-87` | `ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44` | `ML-DSA-87`, `ML-DSA-65` | `ML-DSA-65`, `ML-DSA-44` | `ML-DSA-65`, `ML-DSA-44` |
| Default for new signing keys | `ML-DSA-87` | `ML-DSA-87` | `ML-DSA-65` | `ML-DSA-87` | `ML-DSA-65` | `ML-DSA-65` |
| Classical signatures tolerated | none | `ES384`, `RS384`, `PS384` (deprecated after 2026-12-31, disallowed after 2031-12-31) | `ES256`, `ES384`, `ES512`, `Ed25519`, `Ed448`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512` (deprecated after 2030-12-31, disallowed after 2035-12-31) | `PS256`, `PS384`, `PS512` (deprecated after 2030-12-31, disallowed after 2035-12-31) | none | `ES256`, `ES384`, `ES512`, `Ed25519`, `Ed448`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512` (deprecated after 2030-12-31, disallowed after 2035-12-31) |
| Detached signatures only, never tokens (SLH-DSA) | none | none | `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` (sign and verify) | `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` (sign and verify) | `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` (sign and verify) | `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` (sign and verify) |
| Minimum RSA modulus | not set | 3072 bits | 2048 bits | 3000 bits | not set | 2048 bits |
| Pre-hash (HashML-DSA) | no | no | no | no | no | no |
| Composite signatures | no | no | no | yes | no | no |
| Maximum token size | 8000 bytes | 8000 bytes | 8000 bytes | 8000 bytes | 8000 bytes | 8000 bytes |
| Cookie may carry | opaque reference only | opaque reference only | opaque reference only | opaque reference only | opaque reference only | signed token allowed |
| Minimum TLS version | TLS 1.3 | TLS 1.2 | TLS 1.2 | TLS 1.3 | TLS 1.3 | TLS 1.2 |
<!-- generated:comparison:end -->

## Decisions on 2026-12-04

What each profile decides for every algorithm in the registry on the date
these profiles were revised. Signature rows show whether a verifier may accept
the algorithm; key-establishment rows whether it may be negotiated. "—" means
denied. Generated from the profile files.

<!-- generated:decisions:start -->
| Algorithm | Kind | `cnsa2-strict` | `cnsa2-transitional` | `nist-default` | `eu-hybrid` | `pq-web` | `compat` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ML-DSA-44` | signature | — | — | allowed | — | allowed | allowed |
| `ML-DSA-65` | signature | — | — | allowed | allowed | allowed | allowed |
| `ML-DSA-87` | signature | allowed | allowed | allowed | allowed | — | — |
| `ML-DSA-44-ES256` | signature | — | — | — | — | — | — |
| `ML-DSA-65-ES256` | signature | — | — | — | — | — | — |
| `ML-DSA-65-ES384` | signature | — | — | — | — | — | — |
| `ML-DSA-87-ES384` | signature | — | — | — | — | — | — |
| `ML-DSA-44-Ed25519` | signature | — | — | — | — | — | — |
| `ES256` | signature | — | — | allowed | — | — | allowed |
| `ES384` | signature | — | allowed | allowed | — | — | allowed |
| `ES512` | signature | — | — | allowed | — | — | allowed |
| `Ed25519` | signature | — | — | allowed | — | — | allowed |
| `Ed448` | signature | — | — | allowed | — | — | allowed |
| `RS256` | signature | — | — | allowed | — | — | allowed |
| `RS384` | signature | — | allowed | allowed | — | — | allowed |
| `RS512` | signature | — | — | allowed | — | — | allowed |
| `PS256` | signature | — | — | allowed | allowed | — | allowed |
| `PS384` | signature | — | allowed | allowed | allowed | — | allowed |
| `PS512` | signature | — | — | allowed | allowed | — | allowed |
| `id-hash-ml-dsa-44-with-sha512` | signature | — | — | — | — | — | — |
| `id-hash-ml-dsa-65-with-sha512` | signature | — | — | — | — | — | — |
| `id-hash-ml-dsa-87-with-sha512` | signature | — | — | — | — | — | — |
| `SLH-DSA-SHAKE-128s` | signature (detached only) | — | — | allowed | — | allowed | allowed |
| `SLH-DSA-SHAKE-128f` | signature (detached only) | — | — | allowed | — | allowed | allowed |
| `SLH-DSA-SHAKE-192s` | signature (detached only) | — | — | allowed | allowed | allowed | allowed |
| `SLH-DSA-SHAKE-192f` | signature (detached only) | — | — | allowed | allowed | allowed | allowed |
| `SLH-DSA-SHAKE-256s` | signature (detached only) | — | — | allowed | allowed | allowed | allowed |
| `SLH-DSA-SHAKE-256f` | signature (detached only) | — | — | allowed | allowed | allowed | allowed |
| `x25519` | key establishment | — | — | — | — | — | allowed |
| `secp256r1` | key establishment | — | — | allowed | — | — | allowed |
| `secp384r1` | key establishment | — | allowed | allowed | — | — | allowed |
| `secp521r1` | key establishment | — | — | allowed | — | — | allowed |
| `X25519MLKEM768` | key establishment | — | — | allowed | allowed | allowed | allowed |
| `SecP256r1MLKEM768` | key establishment | — | — | allowed | allowed | allowed | allowed |
| `SecP384r1MLKEM1024` | key establishment | — | allowed | allowed | allowed | allowed | allowed |
| `MLKEM512` | key establishment | — | — | — | — | — | — |
| `MLKEM768` | key establishment | — | — | allowed | — | — | — |
| `MLKEM1024` | key establishment | allowed | allowed | allowed | — | — | — |
| `ML-KEM-512` | key establishment | — | — | — | — | — | — |
| `ML-KEM-768` | key establishment | — | — | allowed | — | allowed | allowed |
| `ML-KEM-1024` | key establishment | allowed | allowed | allowed | — | allowed | allowed |
| `X-Wing` | key establishment | — | — | — | — | allowed | allowed |
<!-- generated:decisions:end -->

## How the dates work

Classical algorithms appear only in **transitional groups**, and every group
has two dates:

- `deprecated_after`: after this day the algorithm is still accepted, with a
  warning (`AllowedDeprecated`, carrying the last accepted day).
- `disallowed_after`: after this day it is rejected (`Denied`, reason
  `Disallowed`).

"After" is literal, as in NIST IR 8547's "Deprecated after 2030; Disallowed
after 2035": with `deprecated_after = "2030-12-31"`, the algorithm is plainly
allowed on 2030-12-31 and deprecated from 2031-01-01.

A transitional group must end: `disallowed_after` may be no later than
31 December of the fifteenth year after the profile's `revised` date, so a
quantum-vulnerable algorithm can never be tolerated indefinitely.

The TLS version check is dated too. TLS 1.2 can only negotiate the classical
elliptic-curve groups, because the hybrid and ML-KEM groups are defined for
TLS 1.3 only. `check_tls_version(TlsVersion::Tls12, as_of)` therefore returns
deprecated once every classical group the profile tolerates is deprecated, and
denied (reason `NoKeyEstablishmentForVersion`) once none is permitted. Under
`nist-default`, TLS 1.2 warns from 2031 and is rejected after 2035.

Every query takes an explicit **as-of date**. The library never reads the
clock on its own; `CivilDate::today_utc()` exists for callers who want today.
This makes decisions reproducible and lets you ask "what breaks in 2031?"
today.

```rust
use latticegate_policy::{builtin, CivilDate, Decision, Role};

let profile = builtin("nist-default")?;
let decision = profile.decide("ES256", Role::Verify, CivilDate::parse("2031-06-01")?)?;
if let Decision::AllowedDeprecated { until, reason, basis } = &decision {
    // Warn, and say why, with the citation.
    eprintln!("ES256 accepted until {until}: {reason}; see {}", basis[0].url);
}
```

> [!note] Dates are data
> When an authority changes a deadline, the profile file changes, not the
> code. NIST announced on 2026-12-03 that it "will soon release a revised and
> more aggressive deprecation timeline"; when it does, `nist-default` and
> `compat` will move their dates and their `revised` field.

Decisions carry a **reason** and the **basis entries** behind the rule, so a
tool can show the user why something is denied and where that rule comes from.
Names that are not in the registry are an error, never "allowed by default".

To plan a migration, compare two profiles on a date. The report lists what
would be newly denied, newly deprecated and newly permitted on that date. It
also lists the algorithms both profiles accept today whose rejection date the
target sets earlier (`sunset_earlier`) or whose warning starts earlier
(`deprecation_earlier`). Finally it says whether the minimum TLS version, the
cookie policy, the token-size limit, the token lifetime or the RSA minimum
would tighten. `breaks_anything()` is true if the move rejects anything the
current profile accepts, now or on any later date:

```rust
use latticegate_policy::{builtin, compare, CivilDate};

let report = compare(&builtin("compat")?, &builtin("pq-web")?, CivilDate::parse("2026-12-04")?);
for change in &report.newly_denied {
    println!("{} ({}): {}", change.algorithm, change.role, change.after);
}
```

## Token size budgets

Post-quantum signatures break deployments by size, not CPU. With the token
and DPoP proof measured in this project's research (an OIDC-style JWT with a
369-byte payload), the crate's arithmetic reproduces the measured sizes
exactly:

| Algorithm | JWT | `DPoP:` header (proof embeds the key) | JWK Set, 3 keys |
| --- | --- | --- | --- |
| ES256 | 648 | 544 | 502 |
| ML-DSA-44 | 3,795 | 5,909 | 5,452 |
| ML-DSA-65 | 4,980 | 8,232 | 8,011 |
| ML-DSA-87 | 6,738 | 11,127 | 10,570 |

`check_token` takes a profile, a description of the token (payload size, other
header members, transport: `Authorization: Bearer`, cookie, or DPoP) and a
date, computes the worst case over every algorithm the profile accepts, and
reports which documented limits it exceeds and by how much, with the URL of
the documentation. The profile's own `max_token_bytes` rule is checked
against every JWT in the request, so with DPoP the proof counts as well as the
access token. RSA sizes assume the modulus you give (4096 bits by default); it
must be at least the profile's minimum (or RFC 7518's 2048 bits) and at most
16,384 bits. The arithmetic saturates instead of overflowing, and a request
whose size does not fit is rejected. The limits table
([`data/limits.toml`](../crates/policy/data/limits.toml)) covers the RFC 6265
cookie floor, nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS ALB, API
Gateway (HTTP, REST and private REST), CloudFront, Cloudflare and the HTTP/2
HPACK table; every row quotes the vendor's text and was confirmed against it
on 2026-12-04. Where a vendor writes "16 K" or "128 KB" without saying whether
it means 1000 or 1024, the table uses the smaller number.

Two results matter most: an ML-DSA-65 or -87 JWT does not fit in a cookie,
and an ML-DSA-65 or -87 DPoP proof does not fit in nginx's or Apache's
default header buffer.

## Writing a custom profile

Start from a built-in file (`builtin_source("pq-web")` returns its text) and
change it. A profile is TOML with `schema = 1`:

```toml
schema = 1
name = "acme-internal"          # lowercase letters, digits, hyphens
title = "ACME internal services"
status = "provisional"          # stable | provisional | experimental
revised = "2026-12-04"          # dates are quoted strings, YYYY-MM-DD
audience = "ACME platform teams"
description = "What it is for. What this profile is NOT: ..."

[[basis]]                       # one entry per source; every entry must be cited
id = "rfc9964"
source = "RFC 9964, ML-DSA for JOSE and COSE (May 2026)"
url = "https://www.rfc-editor.org/rfc/rfc9964"
note = "What the source says that the rules rely on."

[key_establishment]
allowed = [                     # in order of preference
  { algorithm = "X25519MLKEM768", basis = ["..."] },
]
unlisted_basis = []             # optional: sources for denying everything else

[[key_establishment.transitional]]
algorithms = ["x25519"]         # quantum-vulnerable algorithms only
deprecated_after = "2030-12-31"
disallowed_after = "2035-12-31"
note = "Why they are tolerated."
basis = ["..."]

[signatures]
allowed = [{ algorithm = "ML-DSA-65", basis = ["rfc9964"] }]
default = { value = "ML-DSA-65", basis = ["rfc9964"] }
prehash = { value = false, basis = ["..."] }     # HashML-DSA permitted?
composite = { value = false, basis = ["..."] }   # composite signatures permitted?
rsa_min_modulus_bits = { value = 3072, basis = ["..."] }  # optional

[[signatures.transitional]]
algorithms = ["ES256"]
use = "verify-only"             # or "sign-and-verify"
deprecated_after = "2030-12-31"
disallowed_after = "2035-12-31"
note = "Accept tokens already issued; issue no new ones."
basis = ["..."]

[tokens]
max_token_bytes = { value = 8000, basis = ["..."] }
cookie = { value = "opaque-only", basis = ["..."] }  # or "signed-token-allowed"
max_lifetime_seconds = { value = 900, basis = ["..."] }  # optional

[tls]
min_version = { value = "1.3", basis = ["..."] }     # "1.2" or "1.3"
```

Load it with `Profile::from_toml_str`. Loading validates the whole file and
rejects, with a message that names the rule:

- invalid TOML (the message gives the line and column), an unsupported or
  missing `schema`, unknown keys, malformed dates;
- a blank `title`, `description`, `audience` or transitional `note`;
- the name of a built-in profile (a modified copy must be renamed, so reports
  never show a custom policy under a built-in name);
- an algorithm name not in the registry (names are case-sensitive; the error
  suggests the right spelling), or in the wrong list (a KEM among signatures);
- an algorithm listed twice, or both allowed and transitional;
- a quantum-vulnerable algorithm in an `allowed` list: it must go in a
  transitional group, so that it always has a date after which it is rejected;
- a non-vulnerable algorithm in a transitional group;
- `disallowed_after` earlier than `deprecated_after`, or later than
  31 December of the fifteenth year after `revised`;
- a rule without a basis, a rule that cites the same basis twice, a basis id
  that does not exist, a basis entry no rule cites, a basis URL that is not
  `https://` with a host and no spaces;
- a default signature algorithm that is not allowed;
- a HashML-DSA or composite algorithm while `prehash` or `composite` is false;
- an RSA algorithm listed without `rsa_min_modulus_bits`, or an RSA minimum
  below RFC 7518's 2048 bits.

The registry holds JOSE names (`ML-DSA-44/65/87`, `ES256/384/512`,
`RS256…PS512`, `Ed25519`, `Ed448`, the draft composite names such as
`ML-DSA-65-ES256`), TLS 1.3 group names (`X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, `x25519`,
`secp256r1`, `secp384r1`, `secp521r1`), application-layer KEMs
(`ML-KEM-512/768/1024`, `X-Wing`) and HashML-DSA by NIST object identifier
name (`id-hash-ml-dsa-65-with-sha512`, alias `HashML-DSA-65`). The polymorphic
JOSE name `EdDSA`, pre-standard names (`Kyber768`, `Dilithium3`) and the
pre-RFC TLS group `X25519Kyber768Draft00` are deliberately absent. Symmetric
MACs such as `HS256` are not in the registry: they are not public-key
algorithms and are already quantum-safe with 256-bit keys.

## What the profiles do not promise

- **No compliance, approval or certification.** See the warning at the top.
  A profile is an input to your own assessment, not a substitute for it.
- **No validated cryptography.** Profiles say which algorithms to use, not
  whose implementation. If you need FIPS 140-3 validated modules, see
  [compliance.md](compliance.md).
- **Not every rule in the sources.** The profiles encode what can be checked
  per algorithm, per date and per token. They do not encode program deadlines
  that apply to particular system categories (M-26-15 high-value assets, the
  CNSA per-product-category table), cipher suites, certificate profiles,
  firmware signing (LMS/XMSS), finite-field Diffie-Hellman groups or token
  lifetimes; no built-in profile sets `max_lifetime_seconds`, because no cited
  source gives a number.
- **Not a dual-signature check.** `eu-hybrid` allows ML-DSA and RSA-PSS but
  cannot require that a message carries both. BSI also says keys for hybrid
  signatures should be generated for that purpose only and never used for
  non-hybrid signatures; a profile cannot enforce that either.
- **No forecasts.** The dates are the published ones. NIST has said its dates
  will become more aggressive; a profile only changes when a source does.

## Sources

Each profile file lists its own sources in `[[basis]]` with the passage relied
on. The NSA documents block automated downloads; their text was confirmed by
reading the PDFs in a browser on 2026-12-04.

- NSA, Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push Toward
  Post-Quantum", December 2026:
  <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
- NSA, CNSA 2.0 and Quantum Computing FAQ, Ver. 2.2, October 2026:
  <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF>
- draft-becker-cnsa2-tls-profile-06 (NSA), 2026-10-30:
  <https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html>
- NIST IR 8547 (final, 2026-10-27):
  <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- NIST statement of 2026-12-03:
  <https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security>
- OMB M-26-15 (2026-06-24):
  <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>
- NIST IR 8587 (final, September 2026):
  <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8587.pdf>
- NIST SP 800-52 Rev. 2 (August 2019), and NIST's 2026-11-19 notice of its
  revision:
  <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf>,
  <https://csrc.nist.gov/News/2026/nist-will-revise-tls-guidelines>
- BSI TR-02102-1, Version 2026-01:
  <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf>
- BSI TR-02102-2 (TLS), Version 2026-01:
  <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf>
- ANSSI views on the PQC transition (2022), and its 2023 follow-up:
  <https://messervices.cyber.gouv.fr/guides/en-anssi-views-post-quantum-cryptography-transition>,
  <https://messervices.cyber.gouv.fr/documents-guides/follow_up_position_paper_on_post_quantum_cryptography.pdf>
- EU coordinated PQC roadmap v1.1 (2025-06-11):
  <https://ec.europa.eu/newsroom/dae/redirection/document/117507>
- FIPS 203 and FIPS 204; RFC 6265, 7518, 8446, 9864, 9881, 9964, 10024;
  draft-ietf-tls-mlkem-11, draft-connolly-cfrg-xwing-kem-11,
  draft-ietf-jose-pq-composite-sigs-07: linked from the profile files.
