# latticegate (command-line tool)

Post-quantum keys, signatures and JSON Web Tokens from the command line, and
the answer to the question every migration runs into first: **will these
tokens still fit through my infrastructure?**

- `keygen`, `sign`, `verify`: ML-DSA (FIPS 204) and ML-KEM (FIPS 203) keys and
  detached signatures.
- `jwt sign`, `jwt verify`, `jwt inspect`, `jwk`: ML-DSA JSON Web Tokens as
  standardized in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964).
- `policy`: what a policy profile (CNSA 2.0, NIST, EU, web) allows, until
  when, and why, with sources.
- `doctor`: the worst-case size of your tokens against the documented limits
  of browsers, nginx, Apache, Node.js, HAProxy, Envoy, AWS, Cloudflare and
  HTTP/2, with an exit status that can gate CI.
- `scan`: where a codebase uses RSA and elliptic-curve signatures (`scan
  code`), and what a TLS endpoint negotiates (`scan tls`), judged against a
  profile, with a CycloneDX cryptographic bill of materials.

> [!warning] Status: experimental — unaudited
> The cryptography underneath ([`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa),
> [`latticegate-mlkem`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mlkem)) implements FIPS 204 and FIPS 203 and is
> tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors. It has not
> been independently audited and is **not** a FIPS 140-3 validated module. Do
> not rely on it to protect production secrets yet. `latticegate info` says
> so every time; [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance) says what would
> change that.

## Install

```sh
cargo install latticegate-cli --locked   # installs the binary `latticegate`
latticegate --version
```

Rust 1.85 or later. The optional features are described [below](#features).

Or download a prebuilt binary from
[GitHub Releases](https://github.com/BetaBots-LLC/latticegate/releases):
archives for Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows
(x86-64), named `latticegate-<version>-<target>.tar.gz` (`.zip` for
Windows), built with the `hybrid`, `classical`, `slh-dsa` and `scan-tls` features. Each archive has a signed
build attestation, and the release lists every archive's SHA-256 in
`SHA256SUMS`:

```sh
gh attestation verify latticegate-0.2.0-x86_64-unknown-linux-musl.tar.gz --repo BetaBots-LLC/latticegate
sha256sum --check --ignore-missing SHA256SUMS   # or: shasum -a 256 --check --ignore-missing SHA256SUMS
```

From a checkout of this repository:
`cargo install --locked --path crates/cli`.

Three more ways, all with the release's binaries (since 0.2.0):

- **npm**, for JavaScript projects, nothing compiled:
  `npx latticegate-cli doctor`, or `npm install --save-dev latticegate-cli`
  and then `npx latticegate`. Linux (x86-64, arm64), macOS (arm64,
  x86-64) and Windows (x86-64), Node.js 20 or later. The package holds a
  launcher; npm installs the binary for your platform as an optional
  dependency, and nothing runs at install time
  ([how it works](https://github.com/BetaBots-LLC/latticegate/tree/main/packages/cli)).
- **cargo-binstall**: `cargo binstall latticegate-cli` downloads the
  release archive for your machine instead of compiling.
- **Homebrew** (macOS, Linux): each GitHub release carries the formula
  `latticegate.rb`.

The Linux archives hold static (musl) binaries that run on any
distribution, Alpine included, and are named
`latticegate-<version>-x86_64-unknown-linux-musl.tar.gz` and
`latticegate-<version>-aarch64-unknown-linux-musl.tar.gz`. Those of 0.1.x
are `-unknown-linux-gnu`, linked against the system's glibc. Why:
[ADR 0008](https://latticegate.dev/docs/project/decisions/0008-command-line-tool-on-npm-and-binstall).

## Five-minute tour

Every output below is real, from one run of the commands as written.

**1. Make a signing key.** ML-DSA-65 is the default; the private key is a
32-byte seed in a file only you can read (on Unix; see [Windows](#windows)),
and the public key goes next to it.

```console
$ latticegate keygen --out issuer.jwk
Generated an ML-DSA-65 key pair (jwk format).
  private key: issuer.jwk (owner-only, mode 0600)   keep it secret
  public key:  issuer.pub.jwk
  key ID:      cTb5ajcnTY2nngxffli3oRq_EUoe1KO3mJNXdySfOhw   (RFC 7638 thumbprint)
Next: latticegate jwt sign --key issuer.jwk --claims claims.json
```

**2. Issue a token.** Claims are a JSON file. A token without `exp` gets
`iat` and `exp` (five minutes), so nothing lives forever by accident.

```console
$ echo '{"iss":"https://id.example.com","sub":"user-123","aud":"orders-api"}' > claims.json
$ latticegate jwt sign --key issuer.jwk --claims claims.json > token.jwt
warning: this token is 4661 bytes, more than the 4096 bytes browsers must support per cookie (RFC 6265, Section 6.1); keep it out of cookies, and run `latticegate doctor` for the full check
```

**3. Verify it** the way an API would: the issuer's public key, the issuer's
name, your audience. The allow-list of algorithms comes from the `pq-web`
profile unless you choose another.

```console
$ latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com --audience orders-api token.jwt
Valid token.
  algorithm:  ML-DSA-65 (post-quantum)
  issuer:     https://id.example.com
  key:        ML-DSA-65 key cTb5ajcnTY2nngxffli3oRq_EUoe1KO3mJNXdySfOhw
  subject:    user-123
  allow-list: ML-DSA-65, ML-DSA-44 (from profile pq-web)
  issued:     2026-12-05T06:58:35Z (now)
  expires:    2026-12-05T07:03:35Z (in 5m 0s)
claims:
{
  "aud": "orders-api",
  "exp": 1796454215,
  "iat": 1796453915,
  "iss": "https://id.example.com",
  "sub": "user-123"
}
```

A token for someone else is refused, with exit status 1 and a hint:

```console
$ latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com --audience billing token.jwt
error: token rejected: token is not intended for this audience (aud claim)
hint: pass the audience this service answers to with --audience (`latticegate jwt inspect` shows the token's aud)
```

**4. Publish the public key** as a JWK Set for your `jwks_uri`:

```console
$ latticegate jwk public --set issuer.jwk > jwks.json
$ head -c 100 jwks.json
{"keys":[{"alg":"ML-DSA-65","kid":"cTb5ajcnTY2nngxffli3oRq_EUoe1KO3mJNXdySfOhw","kty":"AKP","pub":"I
```

**5. Check the size budget before production.** The warning in step 2 was
the short version. `doctor` checks the worst case under a profile against
every documented limit, with the source of each:

```console
$ latticegate doctor --transport cookie --claims claims.json
Token size check: profile pq-web on 2026-12-05, sent as cookie
claims: 102 bytes (claims.json (with iat and exp as `jwt sign` adds them))
header: {"alg","kid","typ":"JWT"} with a 43-character kid

Sizes, largest first:
  ML-DSA-65    token   4661 bytes
  ML-DSA-44    token   3476 bytes

Limits:
  EXCEEDED  Browser cookie storage (RFC 6265 minimum that browsers must support)   4709 > 4096 bytes
            4709 bytes with ML-DSA-65 exceeds 4096 by 613 bytes: Browsers are only required to store cookies up to this size; a larger cookie may be dropped without any error.
            source: RFC 6265, HTTP State Management Mechanism, §6.1 <https://www.rfc-editor.org/rfc/rfc6265#section-6.1>
  ok        nginx (large_client_header_buffers 4 8k)                               4679 <= 8192 bytes
  ...
  note      HTTP/2 HPACK dynamic table (SETTINGS_HEADER_TABLE_SIZE default 4,096)  4707 > 4096 bytes
            ...
  ok        profile pq-web: maximum token size                                     4661 <= 8000 bytes
  EXCEEDED  profile pq-web: what a cookie may carry
            this profile allows only an opaque session reference in cookies; keep the signed token server-side
            ...

Result: DOES NOT FIT. 2 limit(s) exceeded. Keep large tokens out of cookies (use an opaque session reference), raise the server limits shown, or use a smaller parameter set.
1 informational limit(s) exceeded (slower, not rejected).
```

(Lines marked `...` are shortened here.) The exit status is 1, so the same
command fails a CI job. As a bearer token, the same token fits everywhere the
table covers (`latticegate doctor --claims claims.json` exits 0).

**6. Ask the policy.** Is ML-DSA-44 acceptable for us, and on what authority?

```console
$ latticegate policy check ML-DSA-44
ML-DSA-44 (post-quantum) under profile pq-web on 2026-12-05:
  verify:            ALLOWED
  sign:              ALLOWED
sources:
  [fips204] NIST FIPS 204, Module-Lattice-Based Digital Signature Standard (August 2024)
      https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
  [rfc9964] RFC 9964, ML-DSA for JOSE and COSE (May 2026)
      https://www.rfc-editor.org/rfc/rfc9964
```

That is the whole workflow. Nothing above needed a choice of algorithm,
randomness, key format or allow-list, and none of the defaults is the
insecure one.

## Other tasks

Sign and verify files (detached, hedged ML-DSA; the file is streamed, so any
size works):

```console
$ printf 'v1.0 release notes\n' > notes.txt
$ latticegate sign --key issuer.jwk --out notes.sig notes.txt
Signed notes.txt (19 bytes) with ML-DSA-65: 3309 bytes of signature written to notes.sig.
$ latticegate verify --key issuer.pub.jwk --signature notes.sig notes.txt
Valid ML-DSA-65 signature over notes.txt (19 bytes).
```

Sign releases with SLH-DSA (FIPS 205), the hash-based signature, when the
tool is built with the `slh-dsa` feature (the prebuilt binaries are). Its
security rests on SHAKE256 alone, not on lattices; it pays with large
signatures (7,856 to 49,856 bytes) and, for the "s" sets, about a second per
signature. It is for detached signatures only: no JOSE identifier is
registered for SLH-DSA, so `jwk` and `jwt` refuse its keys. Keys are PEM
(RFC 9909) or hex; the message is read into memory (up to 1 GiB):

```console
$ latticegate keygen --alg SLH-DSA-SHAKE-128s --out release-signer.pem
Generated an SLH-DSA-SHAKE-128s key pair (pem format).
  private key: release-signer.pem (owner-only, mode 0600)   keep it secret
  public key:  release-signer.pub.pem
  SLH-DSA-SHAKE-128s signatures are 7856 bytes; they are for detached signatures (files, releases, documents), not tokens.
Next: latticegate sign --key release-signer.pem --out FILE.sig FILE
$ latticegate sign --key release-signer.pem --context acme-release-v1 --out notes.sig notes.txt
warning: SLH-DSA-SHAKE-128s signs slowly: about half a second to a second per signature on a desktop processor (the "f" sets sign in tens of milliseconds)
Signed notes.txt (19 bytes) with SLH-DSA-SHAKE-128s: 7856 bytes of signature written to notes.sig.
$ latticegate verify --key release-signer.pub.pem --context acme-release-v1 --signature notes.sig notes.txt
Valid SLH-DSA-SHAKE-128s signature over notes.txt (19 bytes).
$ latticegate jwk public release-signer.pub.pem
error: SLH-DSA-SHAKE-128s keys have no JWK or JWT form: no JOSE (JWK or JWS) identifier is registered for SLH-DSA; the only document that defines one, draft-ietf-cose-sphincs-plus, is an Internet-Draft
hint: for SLH-DSA use PEM or hex key files and `latticegate sign` / `latticegate verify` for detached signatures; for JWKs and JSON Web Tokens use ML-DSA (for example --alg ML-DSA-65)
```

`latticegate doctor --alg SLH-DSA-SHAKE-128s` and `latticegate policy check
SLH-DSA-SHAKE-128s` say the same, with the size its signature would have as a
token and which header and cookie limits that would exceed, and what each
profile permits for it.

Test an ML-KEM integration (shared secrets go to owner-only files, never to
the terminal unless you insist with `--force-terminal`):

```console
$ latticegate keygen --alg ML-KEM-768 --out receiver.pem
Generated an ML-KEM-768 key pair (pem format).
  private key: receiver.pem (owner-only, mode 0600)   keep it secret
  public key:  receiver.pub.pem
Next: latticegate kem encapsulate --key receiver.pub.pem --ciphertext-out ct.bin --secret-out secret.bin
$ latticegate kem encapsulate --key receiver.pub.pem --ciphertext-out ct.bin --secret-out sender.secret
Encapsulated with ML-KEM-768: 1088-byte ciphertext to ct.bin, 32-byte shared secret to sender.secret.
$ latticegate kem decapsulate --key receiver.pem --ciphertext ct.bin --secret-out receiver.secret
Decapsulated with ML-KEM-768: 32-byte shared secret written to receiver.secret.
Decapsulation never reports a modified ciphertext (implicit rejection): compare the secrets, or use them, to find out.
$ cmp sender.secret receiver.secret && echo "same secret"
same secret
```

More:

| You want | Run |
| --- | --- |
| Version, backend, maturity, algorithms, features | `latticegate info` |
| A key a profile asks for (ML-DSA-87 for CNSA 2.0) | `latticegate keygen --profile cnsa2-strict --out cnsa.jwk` |
| PEM key files (PKCS#8 seed form, SubjectPublicKeyInfo) | `latticegate keygen --format pem --out signer.pem` |
| A token's header and claims, **without verifying** | `latticegate jwt inspect token.jwt` |
| An OAuth access token (RFC 9068) | `latticegate jwt sign --key issuer.jwk --claims claims.json --type at+jwt` |
| The `kid` of a key | `latticegate jwk thumbprint issuer.pub.jwk` |
| The public JWK of any key file | `latticegate jwk public signer.pem` |
| The built-in profiles | `latticegate policy list` |
| One profile, with every source | `latticegate policy show nist-default` |
| What is allowed in 2031 | `latticegate policy check ES256 --profile nist-default --date 2031-01-01` |
| A size check for one algorithm, DPoP-bound | `latticegate doctor --alg ML-DSA-65 --transport dpop` |

`latticegate <command> --help` is the full reference for each command, with
examples and exit statuses.

Find the classical signatures a codebase uses, and what a TLS endpoint
negotiates ([the guide](https://latticegate.dev/docs/guides/scan) explains
every line of the reports, what is read and what a clean report does not
prove):

```sh
latticegate scan code .                                   # file, line, algorithm, how it was found
latticegate scan code services/auth --cbom auth.cdx.json  # also a CycloneDX 1.7 CBOM
latticegate scan tls api.example.com                      # group, signature, certificate
latticegate scan tls 10.0.0.5:8443 --server-name api.internal --ca internal-ca.pem
```

Each is read-only. A finding is an exact classical name (`RS256`, `ES256`,
`EdDSA` …) bound to a use: an argument of a `jsonwebtoken`, `jose`,
PyJWT, golang-jwt or Rust `jsonwebtoken` call, a JWK, or an algorithm
setting (or its default) in code, JSON, YAML, TOML, env, INI or properties
files; or a jsonwebtoken, jose or golang-jwt verification call that names
no algorithm (`unpinned`). Names in comments, documentation, test names
and lockfiles are not findings; files in scope that are not read
(minified, binary, too large) are listed and make the scan incomplete.
Suppress a finding, with a reason the report keeps showing, in
`.latticegate-scan.toml`; the report always says which suppression file was
used. `scan tls` judges every certificate presented, and a handshake whose
signature does not verify is never a clean result. `scan tls` needs the
`scan-tls` feature (below).

### In CI

```yaml
- name: No classical algorithm in use (suppressions pinned to the base branch)
  run: |
    git show origin/main:.latticegate-scan.toml > "$RUNNER_TEMP/scan.toml" || : > "$RUNNER_TEMP/scan.toml"
    latticegate scan code . --strict --suppressions "$RUNNER_TEMP/scan.toml" --cbom "$RUNNER_TEMP/cbom.cdx.json"
- name: Post-quantum tokens fit our proxies
  run: latticegate doctor --profile pq-web --claims config/typical-claims.json --other-headers-bytes 1500
- name: No deprecated algorithm in our verifier configuration
  run: latticegate policy check RS256 --profile compat --fail-on-deprecated
```

## Safe defaults, and where the flexibility is

| Default | One level down |
| --- | --- |
| ML-DSA-65 for new keys, ML-KEM-768 for KEM keys | `--alg`, or `--profile` to take the profile's default |
| Private keys are seeds ([ADR 0004](https://latticegate.dev/docs/project/decisions/0004-seed-only-private-keys)), in files created 0600 (on Unix; see [Windows](#windows)), never overwritten | `--force` to replace a file; `--out -` to a pipe |
| Private keys and shared secrets never printed to a terminal | `--force-terminal` |
| `jwt sign` prints the issued token on standard output (it is not refused on a terminal; a token is a credential, so redirect it to a file or pipe it) | `--out FILE` writes it owner-only (0600 on Unix) |
| Several output files are written all or none: a refused or failed command removes the files it wrote | — |
| Hedged signing with fresh randomness from the operating system | none: there is no deterministic mode |
| `jwt verify` allow-list from the `pq-web` profile, with its 8000-byte token limit | `--profile NAME`, or `--alg` (repeatable) |
| Audience always checked | `--any-audience`, stated in a warning |
| Classical algorithms refused | `--accept-classical` with a `classical` build, reported as quantum-vulnerable on every token |
| Tokens get `exp` five minutes after `iat` when the claims have none | `--expires-in SECONDS` |
| Tokens and keys read from files or standard input, never from arguments (which end up in shell history) | — |

## Key files

| Format | Private key | Public key | Algorithms |
| --- | --- | --- | --- |
| `jwk` (default for ML-DSA) | `AKP` JWK with `priv` = the 32-byte seed (RFC 9964, Section 4) | `AKP` JWK; a JWK Set with `jwk public --set` | ML-DSA |
| `pem` (default for ML-KEM and SLH-DSA) | PKCS#8 `PRIVATE KEY`, seed form (RFC 9881, RFC 9935); for SLH-DSA the 4n-byte FIPS 205 key (RFC 9909), which begins with the seed and is checked on import | `PUBLIC KEY` (SubjectPublicKeyInfo) | all |
| `hex` | the seed (3n bytes for SLH-DSA) | the encoded public key | all; **does not record the algorithm**, so loading it needs `--alg` |

Every command reads all three, detecting the format from the contents, and
also reads PKCS#8 and SubjectPublicKeyInfo in binary DER. PKCS#8 keys in the
expanded and "both" forms are read too (and validated; a "both" key whose
halves disagree is rejected), but keys are always written as seeds. Encrypted
PKCS#8 is not read. Commands that verify refuse private keys: a verifier never
needs one.

## Exit status

| Code | Meaning |
| --- | --- |
| 0 | Success: the key was written, the signature or token is valid, the algorithm is allowed, the token fits. |
| 1 | A negative answer: the signature or token is invalid, the policy denies the algorithm, the token exceeds a limit, or `scan` found a classical algorithm in use (or, in code, a verification call that names none). |
| 2 | The command line is wrong (including an inconsistent configuration, such as a key outside the allow-list). |
| 3 | An input could not be read or is malformed: a missing file, a corrupt key, invalid JSON, a key of the wrong algorithm; or `scan` could not scan (an unreadable path or file, an invalid suppression file, a bound reached with nothing found, with `--strict` anything excluded, stale or not read; an endpoint that could not be reached or does not speak TLS, or whose handshake signature did not verify). |
| 4 | Refused for safety: secret output to a terminal, overwriting an existing file, or a CBOM inside the scanned directory, without `--force-terminal` or `--force`. |
| 5 | The operating system failed: the random source, or writing an output file. |

`scan` exits 1 when it finds a classical algorithm in use, whatever the
profile decides about it (the decision is in the report), and 0 when it
found nothing classical in what it read: `scan code` reports `complete:
false` when files in scope were not read or paths were excluded, and
`--strict` turns that into 3. [docs/scan.md](https://latticegate.dev/docs/guides/scan)
has the full tables.

`policy check` exits 0 for "deprecated" (still accepted) unless you pass
`--fail-on-deprecated`. `doctor` exits 1 only for limits marked `error`;
limits marked `info` (the HTTP/2 table) are reported but do not fail.

## JSON output

With `--json`, standard output carries exactly one JSON object, whatever
happens; warnings still go to standard error as text. Schema version 1:

- Every object has `schema` (1), `command` (for example `"jwt verify"`, or
  when the command line could not be parsed, the subcommands named before
  the error, such as `"jwt"`, or `null` if none was), `ok` (true exactly when
  the exit status is 0) and `exit_code`.
- A completed command adds `warnings` (an array of strings) and the members
  below. Negative answers of `policy check` and `doctor` are completed
  commands, with `ok: false`.
- An error adds `error`: `code` (a stable identifier such as
  `file-not-found`, `invalid-signature`, `token-rejected`, `usage`),
  `message`, `hint` (or `null`). A rejected signature or token also has
  `valid: false`, and a rejected token has `kind`: `malformed`, `key`,
  `policy`, `signature`, `configuration` or `random`.

| Command | Members |
| --- | --- |
| `info` | `version`, `backend` (`name`, `maturity`, `audited`, `fips_140_3_validated`, `core_version`, `version` (the backend's code: AWS-LC's version with `aws-lc`), `refused` (what the backend refuses; empty for `native`), `fips_mode` (`true` only if the linked AWS-LC is AWS-LC-FIPS, because a crate of the build enabled `aws-lc-rs/fips`; not a validation claim), `self_test_failures` (the checks of the AWS-LC self-test the linked library failed; empty when it passed, and for `native`), `core_features`, `data_independent_timing`, `components`), `features`, `algorithms`, `profiles`, `statement` |
| `keygen` | `algorithm`, `kind`, `format`, `private_key` (path), `public_key` (path), `public_key_text`, `kid`, `profile` |
| `sign` | `algorithm`, `message`, `message_bytes`, `context_bytes`, `signature_bytes`, `signature_base64`, `signature_file`, `hedged` |
| `verify` | `valid`, `algorithm`, `message`, `message_bytes`, `context_bytes` |
| `kem encapsulate` | `algorithm`, `ciphertext_bytes`, `ciphertext_file`, `ciphertext_base64`, `shared_secret_bytes`, `shared_secret_file` |
| `kem decapsulate` | `algorithm`, `ciphertext_bytes`, `shared_secret_bytes`, `shared_secret_file` |
| `jwt sign` | `token`, `algorithm`, `kid`, `token_bytes`, `header`, `claims`, `added_claims`, `token_file` |
| `jwt verify` | `valid`, `algorithm`, `post_quantum`, `issuer`, `kid`, `allow_list`, `allow_list_source`, `header`, `claims`, `times` |
| `jwt inspect` | `verified` (always `false`), `warning`, `algorithm`, `post_quantum`, `token_bytes`, `signature_bytes`, `header`, `claims`, `times` |
| `jwk thumbprint` | `algorithm`, `thumbprint`, `thumbprint_uri` (RFC 9278), `kid` |
| `jwk public` | `algorithm`, `kid`, `jwk`, `jwk_set` (one of them `null`), `file` |
| `policy list` | `profiles` (`name`, `title`, `status`, `revised`, `audience`, `default_signature`), `note` |
| `policy show` | `name`, `title`, `status`, `revised`, `audience`, `description`, `key_establishment`, `signatures`, `tokens`, `tls`, `basis`, `note` |
| `policy check` | `profile`, `algorithm`, `quantum`, `date`, `decisions` (`role`, `decision`, `reason`, `until`, `basis`), `permitted`, `allowed_by` |
| `doctor` | `profile`, `algorithm`, `date`, `transport`, `claims_bytes`, `claims_source`, `header_extra_bytes`, `sizes`, `worst_case`, `checks` (`id`, `component`, `severity`, `limit_bytes`, `measured_bytes`, `excess_bytes`, `algorithm`, `exceeded`, `explanation`, `source`, `url`), `exceeded_errors`, `exceeded_info`, `fits` |
| `scan code` | `root`, `profile`, `date`, `findings` (`file`, `line`, `algorithm`, `kind`, `confidence`, `library`, `symbol`, `use`, `purpose`, `quantum`, `judgement` (`decision`, `reason`, `until`, `deprecated_after`, `disallowed_after`, `basis`)), `suppressed` (the same, and `reason`), `stale_suppressions` (`path`, `algorithm`, `line`, `reason`), `suppression_file` (`path`, `origin`: `scanned-tree`, `command-line` or `none`, `inside_scanned_tree`, `ignored`), `excluded` (`by`, `paths`, `total`), `files` (`scanned`, `bytes`, `entries`, `out_of_scope` (count per reason), `not_read` (per reason: `paths`, `total`), `skipped_directories` (`paths`, `total`), `unreadable` (`paths`, `total`)), `notes`, `complete`, `strict`, `strict_failures`, `cbom`, `note` |
| `scan tls` | `target`, `addresses`, `address`, `server_name`, `profile`, `date`, `handshakes` (`offered_groups`, `completed`, `version`, `cipher_suite`, `group`, `hello_retry_request`, `signature_scheme`, `error` (`code`, `message`, `alert`)), `protocol` (`version`, `cipher_suite`, `judgement`), `key_exchange` (`group`, `quantum`, `hello_retry_request`, `post_quantum_offered`, `post_quantum_chosen`, `post_quantum_supported`, `judgement`), `signature` (`scheme`, `judged_as`, `quantum`, `verified`, `verification`, `judgement`), `certificate` (`subject`, `issuer`, `serial`, `not_before`, `not_after`, `public_key`, `signature_algorithm`, `judged_as`, `quantum`, `chain_length`, `trusted` (`null` unless the handshake signature verified), `trust`, `judgement`), `chain` (`position`, `subject`, `issuer`, `public_key`, `signature_algorithm`, `judged_as`, `quantum`, `signature_verified`, `signature_verification`, `judgement`), `findings` (`kind`, `algorithm`, `quantum`, `judgement`), `cbom`, `note` |

`tests/json_schema.rs` fails if a command's members differ from this table
(`tests/scan_tls.rs` for `scan tls`). An error of `scan tls` adds
`handshakes` to `error`. An incomplete `scan code` is a full report with
`complete: false`, not an error object (exit status 3 when a file or
directory could not be read or a bound was reached, or with `--strict`); so
is a `scan tls` whose handshake signature did not verify (exit status 3).
The members do not change within schema 1; a release that adds, removes or
renames one also increments `schema`.

```console
$ latticegate verify --json --key issuer.pub.jwk --signature notes.sig notes.txt
{"algorithm":"ML-DSA-65","command":"verify","context_bytes":0,"exit_code":0,"message":"notes.txt","message_bytes":19,"ok":true,"schema":1,"valid":true,"warnings":[]}
```

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `hybrid` | off | X-Wing for `keygen` and `kem` (and the X25519MLKEM768 TLS group in `info`). X-Wing follows **draft-connolly-cfrg-xwing-kem-11**, an Internet-Draft: it is draft-pinned, and the wire format may change with a later revision. |
| `classical` | off | Verification-only ES256, Ed25519, EdDSA, RS256 and PS256 for `jwt verify --accept-classical`, so a verifier can accept existing tokens during a migration. Every one is quantum-vulnerable and is reported as such on every token. Needs Rust 1.87 (see [latticegate-jose](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose)). |

| `slh-dsa` | off | SLH-DSA (FIPS 205), the six SHAKE parameter sets `SLH-DSA-SHAKE-128s` to `-256f`, for `keygen` (PEM, hex), `sign` and `verify`: detached signatures only. `jwk` and `jwt` refuse SLH-DSA keys (no JOSE identifier is registered). `doctor` and `policy check` explain its sizes and what each profile permits. |
| `aws-lc` | off | ML-DSA and ML-KEM in [AWS-LC](https://github.com/aws/aws-lc), through `aws-lc-rs`, instead of the first-party code ([ADR 0016](https://latticegate.dev/docs/project/decisions/0016-a-second-backend-aws-lc)). Needs a C compiler (on Windows x86-64 also NASM, or `AWS_LC_SYS_PREBUILT_NASM=1`). ML-DSA keys and tokens are unchanged. What AWS-LC cannot do here is refused with exit status 2 and `error.code` `not-supported-by-backend`: a `--context` or `--context-hex`, ML-KEM key generation and ML-KEM seed keys (expanded PEM keys work), SLH-DSA, X-Wing. `sign` and `verify` read the message into memory (up to 1 GiB) instead of streaming it. `latticegate info` names the backend and lists the refusals. Not in the prebuilt binaries. |
| `scan-tls` | off | `scan tls`: rustls with a TLS provider of this crate's own, in Rust (no C compiler): X25519, P-256, P-384, the first-party ML-KEM and the three hybrid groups of RFC 10024; AES-GCM and ChaCha20-Poly1305; ECDSA, Ed25519, RSA and ML-DSA verification ([ADR 0020](https://latticegate.dev/docs/project/decisions/0020-scan)). Without it, `scan tls` exits 2 with `feature-not-enabled`; `scan code` needs no feature. Needs Rust 1.87. In the prebuilt binaries since 0.2.0. |
| `dit` | off | On AArch64 processors that have it, sets the `DIT` bit (data-independent timing) around every operation on a private key and restores it afterwards. Does nothing on other architectures. `latticegate info` says whether it is on. It is one hardening measure, not a claim that the code is constant-time ([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)). Since 0.1.1. |

```sh
cargo install latticegate-cli --locked --features classical   # or --features hybrid, or several: --features classical,hybrid,slh-dsa,scan-tls,dit
```

The prebuilt binaries on GitHub Releases are built with `hybrid`,
`classical`, `slh-dsa` and `scan-tls`; each
stays off until a command asks for it (`--accept-classical`, `--alg
X-Wing`, `--alg SLH-DSA-SHAKE-128s` or an SLH-DSA key, `scan tls`). They are
not built with `dit` or `aws-lc` yet.

`latticegate info` names the backend. Without features (a run on
2026-12-10, aarch64-apple-darwin):

```console
$ latticegate info
latticegate 0.2.0 (command-line tool)
backend:    native (experimental — unaudited)
audited:    no   FIPS 140-3 validated: no

The cryptography in this build is unaudited and is not FIPS 140-3 validated. It implements FIPS 203 and FIPS 204 and is tested against the NIST ACVP, Wycheproof and C2SP CCTV vectors. Do not rely on it to protect production secrets yet.

features:   none   (available: hybrid, classical, dit, slh-dsa, aws-lc, scan-tls)
timing:     AArch64 data-independent timing (DIT) is not built in (the `dit` feature)
signatures: ML-DSA-44, ML-DSA-65 (default), ML-DSA-87
SLH-DSA:    not built in (the `slh-dsa` feature)
KEMs:       ML-KEM-512, ML-KEM-768 (default), ML-KEM-1024
JWT:        ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9964)
classical:  none (build with the `classical` feature to verify existing tokens during a migration)
profiles:   cnsa2-strict, cnsa2-transitional, nist-default, eu-hybrid, pq-web, compat

components:
  latticegate-mldsa (first-party): ML-DSA (FIPS 204)
  latticegate-mlkem (first-party): ML-KEM (FIPS 203)
  latticegate-keccak (first-party): SHA-3 and SHAKE (FIPS 202) inside ML-KEM and ML-DSA
  latticegate-ct (first-party): constant-time selection and comparison inside ML-KEM and ML-DSA
  latticegate-rng (first-party): the SecureRandom interface and SystemRandom, the source of every key and of hedged-signing randomness
  getrandom (third-party): the operating-system random source behind SystemRandom
  zeroize (third-party): wiping of secret values on drop
  base64ct (third-party): constant-time Base64 for PEM key files
```

Built with `--features aws-lc` (same day and machine):

```console
$ latticegate info
latticegate 0.2.0 (command-line tool)
backend:    aws-lc (third-party — not reviewed by this project)
library:    AWS-LC 5.12.0, the non-FIPS build (aws-lc-sys), through aws-lc-rs; not an AWS-LC-FIPS module
claims:     none: this project makes no FIPS 140-3 validation claim and no audit claim for any build
self-test:  passed (ML-DSA, ML-KEM)

ML-DSA and ML-KEM in this build run in AWS-LC, through aws-lc-rs: another project's code, which this project has not reviewed. This project makes no audit or FIPS 140-3 validation claim for this build, whichever AWS-LC it links; what AWS states about AWS-LC is quoted, with its source, in docs/compliance.md. What AWS-LC cannot do here is refused, not done by this project's own code (the `refused` list). One check runs in this project's code as well: an expanded ML-KEM private key must pass latticegate-mlkem's import checks before AWS-LC receives it, so that both backends refuse the same keys.

features:   aws-lc   (available: hybrid, classical, dit, slh-dsa, aws-lc, scan-tls)
timing:     AArch64 data-independent timing (DIT) is not built in (the `dit` feature)
signatures: ML-DSA-44, ML-DSA-65 (default), ML-DSA-87
SLH-DSA:    not built in (the `slh-dsa` feature)
KEMs:       ML-KEM-512, ML-KEM-768 (default), ML-KEM-1024
JWT:        ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9964)
classical:  none (build with the `classical` feature to verify existing tokens during a migration)
profiles:   cnsa2-strict, cnsa2-transitional, nist-default, eu-hybrid, pq-web, compat

refused by the aws-lc backend:
  ML-DSA with a non-empty context string (aws-lc-rs 1.19 signs and verifies pure ML-DSA with the empty context only)
  HashML-DSA, signing or verifying a pre-hashed message (aws-lc-rs 1.19 has no pre-hash ML-DSA)
  signing or verifying an external message representative μ (aws-lc-rs 1.19 has no external-μ API)
  ML-DSA signing with randomness from the caller (AWS-LC draws the per-signature randomness itself; `sign` signs, hedged, with it)
  ML-KEM key generation and ML-KEM keys from or to a seed (aws-lc-rs 1.19 can neither create an ML-KEM key from its 64-byte seed nor export the seed, and decision record 0004 keeps private keys as seeds; expanded keys import)
  ML-KEM encapsulation with randomness from the caller (AWS-LC draws it itself; `encapsulate` uses it)
  the pairwise-consistency test of an expanded ML-KEM key with randomness from the caller (AWS-LC draws it itself; `from_expanded_bytes` runs the test, after the same deterministic checks as the native backend)
  SLH-DSA (aws-lc-rs 1.19 has no SLH-DSA)
  X-Wing (its private key is a seed that expands into an ML-KEM-768 key pair, which aws-lc-rs 1.19 cannot create from a seed)
  X25519MLKEM768 (not built on AWS-LC: its X25519 half would have to come from AWS-LC as well, so that one algorithm does not mix two backends)

components:
  aws-lc-rs (third-party): ML-DSA (FIPS 204) and ML-KEM (FIPS 203): the Rust interface to AWS-LC, which derives keys from seeds, signs, verifies, encapsulates, decapsulates and checks keys
  aws-lc-sys (third-party): AWS-LC itself, its non-FIPS build (C and assembly, compiled from source by the crate; its ML-KEM is mlkem-native and its ML-DSA mldsa-native), and AWS-LC's random generator; not an AWS-LC-FIPS module
  latticegate-mldsa (first-party): the external-μ hash of public values (`VerifyingKey::mu_hasher`) and the ML-DSA sizes; no key generation, signing or verification
  latticegate-mlkem (first-party): the ML-KEM sizes, the expanded keys of the self-test's known answers (AWS-LC takes no seed), and the checks of every expanded ML-KEM key before AWS-LC receives it (FIPS 203 Section 7.3, and that the secret part belongs to the public part), the same as under the native backend; no key generation, encapsulation or decapsulation for the caller
  latticegate-keccak (first-party): SHAKE256 for the external-μ hash, SHA-3 for the self-test's known answers, and SHA3-256 and SHAKE128 in the checks of an expanded ML-KEM key; AWS-LC has its own SHA-3 for ML-DSA and ML-KEM
  latticegate-ct (first-party): constant-time comparison in the checks of an expanded ML-KEM key (through latticegate-mlkem); no other operation of this backend uses it
  latticegate-rng (first-party): the SecureRandom interface and SystemRandom: the seed of every ML-DSA key (`generate` draws it from the operating system, `generate_with_rng` from the caller); AWS-LC draws every other random value itself
  getrandom (third-party): the operating-system random source behind SystemRandom: the seed of every ML-DSA key `generate` makes
  zeroize (third-party): wiping of secret values on drop (AWS-LC wipes its own keys when it frees them)
  base64ct (third-party): constant-time Base64 for PEM key files
```

## Security notes

- **What runs.** Every cryptographic operation is done by the
  [`latticegate`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/latticegate) core (signatures, KEM, PKCS#8) and
  [`latticegate-jose`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/jose) (tokens), on the first-party primitives. This
  crate adds no cryptography of its own for keys, signatures and tokens.
  `latticegate info` lists every component. The one exception is the TLS
  client of `scan tls` (feature `scan-tls`): rustls with a provider of this
  crate's own, from RustCrypto, dalek and the first-party ML-KEM. It
  protects nothing: it makes one handshake, sends no data and closes.
- **Private keys.** Read into buffers that are wiped when dropped and sized
  up front so they are not reallocated; written through a temporary file
  created with mode 0600 (on Unix) in the destination's directory and moved into place
  (atomically with `--force`; with a hard link otherwise, so a file that
  appears meanwhile is not replaced). A private key file other users can read
  triggers a warning with the `chmod` to run. Wiping is best effort: copies
  in the page cache, swap, the terminal, `serde_json`'s parser or registers
  are out of reach (see the [threat model](https://latticegate.dev/docs/concepts/threat-model)).
- **Hex** for seeds and shared secrets is encoded and decoded without
  branches or table lookups on digit values; Base64 uses the constant-time
  `base64ct`. Nothing is described as constant-time beyond that.
- **Errors** name files, algorithms and rules, never key material. Tests
  check that no private key or shared secret, in any encoding, appears on
  standard output or standard error, on success or on error.
- **`jwt inspect` verifies nothing** and says so on standard error and with
  `"verified": false`. What it prints of a token for people cannot act on the
  terminal: control, bidirectional and invisible characters are written as
  `\uXXXX`, by `jwt verify` too (not in 0.2.0, which prints them as they
  are). With `--json`, the strings are the token's own; escape them before
  you show them to anyone.
- **`--now`** (verify as of a past time) is for reproducing decisions;
  every use is stated in a warning.
- **Not protected:** a compromised machine, the terminal's scrollback when you
  pass `--force-terminal`, shell history if you put secrets in arguments
  yourself, and everything else the [threat model](https://latticegate.dev/docs/concepts/threat-model)
  lists; on Windows, also other accounts that can read the folder you write
  to ([Windows](#windows)).

## Windows

The tool runs on Windows (x86-64), and CI runs the whole test suite there.
What differs from Linux and macOS:

- **No owner-only files.** On Unix, private keys, shared secrets and tokens
  written to a file are created with mode 0600. Windows has no such mode: a
  new file inherits the permissions (the access control list) of its folder,
  and the tool sets none. Where Unix shows `(owner-only, mode 0600)`, the
  summary says `(not owner-only: it inherits its folder's permissions)`.
  Write secrets to a folder only you can read (by default, the folders under
  your user profile can be read only by you, administrators and the
  system), or restrict the file yourself with `icacls`.
- **No warning about a readable private key.** The check that warns when
  other users can read a key file, with the `chmod` to run, is Unix-only.
- **`--force` may fail on a file another program holds open, or one marked
  read-only**: the write then fails (exit status 5) and the existing file
  stays as it was. Close that program, or clear the attribute, and run the
  command again.
- **Line endings.** Text files are written with LF line endings, as on
  Unix; key, token and claims files saved with CRLF line endings are read
  the same way.

Everything else is the same, including all-or-none writes of several
files and the refusal of two spellings of one file (on Windows also `\`
for `/`, and another case of the name).

## Not implemented

- Encrypted PKCS#8 keys; reading expanded ML-DSA private keys from JWK (RFC
  9964 allows only the seed); JWK for ML-KEM keys (no standard defines it);
  JWK and JWT for SLH-DSA keys (only an Internet-Draft defines them); the
  SLH-DSA-SHA2 parameter sets and HashSLH-DSA on the command line.
- Fetching JWK Sets over HTTP: download them, then pass the file.
- JWS other than compact JWTs (`jwt verify` needs a claims set), JWE,
  COSE, HashML-DSA and composite signatures.
- DPoP proof creation or validation (`doctor` estimates DPoP proof sizes).
- Custom profile files: only the six built-in profiles can be named
  (`latticegate-policy` can load custom profiles; this tool does not yet).
- A validated (FIPS 140-3) backend: there is none yet
  ([ADR 0002](https://latticegate.dev/docs/project/decisions/0002-first-party-primitives-with-a-backend-seam)).

## Testing

```sh
CARGO_TARGET_DIR=target/cli cargo test -p latticegate-cli --all-features   # the aws-lc backend
CARGO_TARGET_DIR=target/cli cargo test -p latticegate-cli --features classical,hybrid,slh-dsa,scan-tls,dit
CARGO_TARGET_DIR=target/cli cargo test -p latticegate-cli            # without classical/hybrid
```

`--all-features` includes `aws-lc`: the suites then run against the AWS-LC
backend and assert its refusals (`not-supported-by-backend`), with the
RFC 9935 example keys in expanded form wherever a test needs an ML-KEM key.

The integration tests run the built binary end to end.

| Suite | What it checks |
| --- | --- |
| `tests/signatures.rs` | keygen → sign → verify for every ML-DSA parameter set in every key format; rejection of other messages, flipped bits, wrong-length signatures, private keys given to `verify`, ML-KEM keys given to `sign`; signatures interoperate with the `latticegate` library in both directions (the CLI streams through external μ, the library signs the whole message); ML-KEM encapsulate → decapsulate in PEM and hex, implicit rejection; no overwrite without `--force`; on Unix, private keys, shared secrets and tokens created 0600, which `--force` restores, and on Windows no claim that they are; key, token and claims files with CRLF line endings; refusal to print a private key or a shared secret to a terminal |
| `tests/jwt.rs` | jwt sign → verify → tamper → reject; wrong audience, issuer, type; expiry, `nbf`/`iat` and leeway boundaries with `--now`; allow-lists from profiles and from `--alg`; `none`/HMAC refused; the profile's 8000-byte limit; JWK, JWK Set and PEM keys; tokens interoperate with `latticegate-jose`; `jwt inspect` never claims to verify; with `classical`, the RFC 7515 Appendix A.3 ES256 token accepted only with `--accept-classical` |
| `tests/output_safety.rs` | `--out -` puts only the data on standard output and is refused with `--json`; two spellings of one file (`./x`, `d/../x`, a symbolic link to the directory on Unix, `\` for `/` on Windows, another case on a case-insensitive file system) are refused even with `--force`, and the private key survives; a refused or failed `keygen` or `kem encapsulate` leaves no file behind; a token full of terminal escape sequences, bidirectional and invisible characters is printed escaped |
| `tests/messages.rs` | `--json` usage errors name the missing argument and the subcommand; a key outside a profile's allow-list is reported as such (exit 2); JWKs are classified by member names (a `kid` of `"priv"`, an escaped `"\u0070riv"`); a JWK Set with no usable key says why; a verified `sub` with control characters is shown without them; `doctor --alg` refuses overflowing sizes like the profile path; signing an empty standard input warns |
| `tests/policy_doctor.rs` | `policy check` on both sides of every date boundary of `nist-default` and `cnsa2-transitional`; `doctor` fails an ML-DSA-65 cookie and a DPoP proof behind nginx; its predicted token size equals the length of real tokens from `jwt sign` for all three parameter sets; its single-algorithm path agrees with `latticegate_policy::size::check_token` |
| `tests/vectors.rs` | RFC 9964 Appendix A.1 (keys, thumbprints and signatures for all three parameter sets) and RFC 9881 Appendix C.1, C.2 and C.4 (seed, expanded and both private-key forms, public keys, inconsistent keys rejected), from the copies vendored by `latticegate-jose` and `latticegate` |
| `tests/json_schema.rs` | every command's `--json` object has exactly the members documented above; error objects; exit codes match `exit_code` |
| `tests/secrets.rs` | no private key or shared secret, in hex, Base64 or base64url, appears in any output of any command, including the error paths for corrupt keys |
| `tests/help.rs` | every command's `--help` has a description, examples and exit statuses; this README shows every command |
| `tests/scan_code.rs` | every project of the corpus (`tests/scan-corpus/`: jsonwebtoken, jose, PyJWT, golang-jwt, the Rust `jsonwebtoken`, configuration only, ML-DSA only, decoys only, suppressions) yields exactly the findings of its `<project>.expected.json`, compared on file, line, algorithm, kind, confidence, use, library, symbol and decision (expectations written by hand), with the exit status, completeness and every list of what was not read: a missed finding fails as an invented one does, and a planted one of each is shown to fail; manifests and dependency directories stored as `*.fixture` and given their real names in a temporary copy; suppressions, their origin, `--suppressions`, `--no-suppression-file` and `--strict`; a suppression file that is a link to a marker file (never echoed); control and bidirectional characters in names; nesting 100,000 deep; FIFOs and symbolic links; directories skipped only next to their manifest; a CBOM path in the scanned tree or through a link; incomplete scans; CBOMs valid against the vendored CycloneDX 1.7.2 schema (`tests/cyclonedx/`, checked against its SHA-256) |
| `tests/scan_tls.rs` | with `scan-tls`, against TLS servers on loopback from `tools/tls-test-servers` (rustls with AWS-LC in a package of its own, so that AWS-LC never reaches the tested binary; certificates made at run time): a classical group only (the post-quantum handshake refused with `handshake_failure`), a hybrid group offered and chosen, a hybrid group offered and a classical one chosen by a server that prefers it (the second handshake to the same address), SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768 and MLKEM1024 against AWS-LC, RSA, ECDSA P-256 and P-384, Ed25519 and ML-DSA-65 certificates, an RSA root over an ML-DSA chain (every certificate judged), a CertificateVerify that does not verify (exit 3, no trust statement), control characters in a certificate's name (RFC 4514), TLS 1.2-only servers, a server that stalls, one that drips a byte every 300 ms (the deadline holds), one that closes, one that speaks HTTP, a chain over 1 MiB, a closed port; CBOMs valid against the schema |
| `tests/robustness.rs` | random and mutated key files (all formats), signatures, ciphertexts, tokens and claims, and random command lines, through the binary: no panic, only documented exit statuses |
| `src/fuzz.rs` | 5000 random and mutated inputs in process into every parser (key files for every algorithm, tokens, claims, hex, Base64, signature and ciphertext decoding) |

## License

Apache-2.0 OR MIT.
