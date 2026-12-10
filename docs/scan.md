---
title: "Scan for classical cryptography: latticegate scan"
---

# Scan for classical cryptography

`latticegate scan` answers the first question of a post-quantum migration:
where do we use RSA and elliptic curves today? It has two modes, both
read-only:

- **`latticegate scan code PATH`** finds the token and signature algorithms
  a codebase uses, with file and line.
- **`latticegate scan tls HOST:PORT`** reports the key exchange and the
  signature a TLS endpoint negotiates, and whether it chose a post-quantum
  hybrid group.

Each classical (quantum-vulnerable) algorithm found is judged against a
policy profile (`pq-web` unless you pass `--profile`). Both print a report,
`--json`, and with `--cbom FILE` a cryptographic bill of materials in
CycloneDX 1.7. Why it works the way it does:
[ADR 0020](decisions/0020-scan.md).

> [!important] What a clean report does not prove
> A scan that finds nothing is not evidence that nothing is there: exit
> status 0 means nothing classical was found in what was read. `scan code`
> reads the languages, libraries and file types listed below and nothing
> else: not algorithms chosen at run time or by a condition, options passed
> in a variable, keys in a vault or a hardware module, dependencies,
> binaries, or the files it reports as not read. `scan tls` sees one
> negotiation, with one client, now: other clients, other names on the same
> address, the servers behind a load balancer and the connections the
> endpoint makes itself can differ. Every report says so.

The profiles are this project's reading of published guidance. A finding
"denied" by a profile, or a report without findings, says nothing about
compliance with, approval under, or certification against any document a
profile cites. The profile judges each finding in the report; it does not
change the exit status, which says only whether something classical was
found (in both modes, under every profile).

## Install

`scan code` is in every build. `scan tls` needs the `scan-tls` feature,
which the prebuilt binaries (GitHub Releases, npm `latticegate-cli`,
cargo-binstall, Homebrew) have:

```sh
cargo install latticegate-cli --locked --features scan-tls   # Rust 1.87 or later
```

A build without it answers `scan tls` with exit status 2 and the error code
`feature-not-enabled`.

## Scan a codebase

```console
$ latticegate scan code orders-api
latticegate scan code orders-api (profile pq-web, 2026-12-09)

13 findings (classical, quantum-vulnerable algorithms in use, or verification calls that name none):
  .env:3  ES256  config (JWT_ALG), medium confidence, use: unknown
      pq-web: denied (quantum-vulnerable and not tolerated by this profile)
  config/default.json:4  RS256  config (algorithm), high confidence, use: unknown
      pq-web: denied (quantum-vulnerable and not tolerated by this profile)
  src/auth.js:13  RS256  library-call (jsonwebtoken, jwt.sign), high confidence, use: sign
      pq-web: denied (quantum-vulnerable and not tolerated by this profile)
  [...]
  src/session.js:4  ES256  source-setting (SESSION_ALG), medium confidence, use: unknown
      pq-web: denied (quantum-vulnerable and not tolerated by this profile)
  src/session.js:8  (not pinned)  unpinned (jsonwebtoken, jwt.verify), high confidence, use: verify
      pq-web: unknown (the call names no algorithm, so it accepts whatever the key allows (RS256, ES256 ... for a classical key); name the algorithms it may accept)
  [...]

Suppression file: none; 0 findings suppressed, 0 paths excluded.
Read 7 files (2473 bytes, 18 directory entries visited).
Not read (minified): public/vendor.min.js.
Directories not entered: dist: next to package.json, node_modules: next to package.json.
Out of scope: 1 lockfile, 1 other-type.
INCOMPLETE: not every file in scope was read (listed above and in the warnings).

A scan that finds nothing is not evidence that nothing is there: exit status 0 means nothing classical was found in what was read. [...]
```

(The `node-jsonwebtoken` project of the test corpus,
`crates/cli/tests/scan-corpus/`, scanned on 2026-12-09; `[...]` marks lines
left out here.)

### Reading a finding

`src/auth.js:13  RS256  library-call (jsonwebtoken, jwt.sign), high confidence, use: sign`
says: on line 13 of `src/auth.js`, RS256 is an argument of `jwt.sign` from
`jsonwebtoken`, and the scan is sure of it.

| Kind | What was found | Confidence |
| --- | --- | --- |
| `library-call` | An argument of a call that takes an algorithm, in a file that imports the library: `jsonwebtoken` and `jose` (JavaScript, TypeScript), PyJWT, golang-jwt, the Rust `jsonwebtoken` crate. | high |
| `unpinned` | A verification call that names no algorithm, so it accepts whatever the key allows: `jwt.verify(token, key)` or with an options object without `algorithms` (jsonwebtoken); `jwtVerify`, `compactVerify`, `flattenedVerify`, `generalVerify` likewise (jose); `Parse` or `ParseWithClaims` without `WithValidMethods` or a `SigningMethod` check (golang-jwt). The algorithm is `(not pinned)`. | high |
| `jwk` | The `alg` of a JWK; or its key type (`EC P-256 key`, `RSA key`) when no `alg` it has is a classical JOSE name (none, a typo, `RS1`, a post-quantum name on an RSA key). | high |
| `config` | A setting named `alg`, `algorithm` or `algorithms` in JSON, YAML, TOML, env, INI or properties files (`jwt.algorithm` counts). | high |
| `config` | A setting whose name ends in one of those, or in `alg_values_supported` (`JWT_ALG`, `signing_alg`, `id_token_signing_alg_values_supported`). | medium |
| `source-setting` | An algorithm setting in code outside a known call: `{ algorithm: 'ES384' }`, `JWT_ALGORITHM = "ES384"`, `const JWT_ALG: &str = "EdDSA"`, and a default: `process.env.JWT_ALG \|\| 'RS256'`, `?? 'RS256'`, Python `or "RS256"`, `os.environ.get("JWT_ALG", "RS256")`. | medium |

`use` is what the code does with the algorithm: `sign` (a signing call, a
private JWK), `verify` (a verification call, an allow-list such as
`algorithms`, a public JWK), `key-establishment` (JWE key management such
as `RSA-OAEP-256`, an encryption JWK), or `unknown`, which is judged as
signing, the stricter.

Which verification calls are `unpinned`, library by library:

| Library | Reported | Not reported |
| --- | --- | --- |
| jsonwebtoken | `verify(token, key)`; `verify(token, key, { audience })` | options with `algorithms`; options passed in a variable (not followed) |
| jose | `jwtVerify(token, JWKS)` and the other verify functions, also through `import * as jose`, with an options object without `algorithms` | options with `algorithms`; options in a variable. jose itself still checks that the key fits the header's `alg`. |
| golang-jwt | `jwt.Parse`, `jwt.ParseWithClaims` (any import alias) with no `WithValidMethods` and no `SigningMethod…` check in the call | a `Parse` on a parser made with `NewParser(WithValidMethods(...))`; a key function that checks `t.Method.(*jwt.SigningMethodECDSA)` |
| PyJWT | nothing: `jwt.decode` without `algorithms` raises at run time | |
| Rust `jsonwebtoken` | nothing: `Validation::new` always names an algorithm | |

The second line is the profile's decision on that use, on the date:

- `denied (reason)`;
- `allowed; deprecated after 2030-12-31, disallowed after 2035-12-31`: the
  profile tolerates it for now, and these are its dates (with `--profile
  compat` or `nist-default`);
- `deprecated, accepted until 2035-12-31`: past the first date;
- `unknown (reason)`: the algorithm is not in latticegate's registry
  (`ES256K`, the JWE algorithms), the JWK names none, or the call pins
  none. No profile allows what it does not list.

### What it reads, and what it does not

The scan reports an exact classical name (`RS256`, `ES256`, `EdDSA`,
`RSA-OAEP` …, letter case included) only where it is bound to a use. It
stays silent about everything else, and that is deliberate:

| Read | Not reported |
| --- | --- |
| `.js` `.mjs` `.cjs` `.jsx` `.ts` `.mts` `.cts` `.tsx` `.rs` `.py` `.go` (tokenized: comments and strings are told apart) | names in comments and documentation strings; test names (`it('RS256', ...)`); bare strings and lists (`['RS256', 'ES256']`); comparisons (`alg === 'RS256'`); names inside longer strings; a ternary (`cond ? 'RS256' : x`), which is not followed |
| `.json` `.jwk` `.jwks` (parsed; JSONC comments allowed; a member that appears twice is read twice and noted) | members whose name is not an algorithm setting |
| `.yml` `.yaml` `.toml` `.env` `.env.*` `*.env` `.ini` `.properties` `.cfg` `.conf` | comments, descriptions |
| | post-quantum and hybrid algorithms (`ML-DSA-65`, `ML-DSA-65-ES256`), symmetric ones (`HS256`, `A128KW`), `none` |

**Out of scope**, counted: lockfiles (`package-lock.json`, `yarn.lock`,
`Cargo.lock`, `go.sum`, `poetry.lock` …), documentation and every other
type.

**In scope but not read**, listed by path, and the scan is then
incomplete (`complete: false`): files over 1 MiB; binary files; files that
are not UTF-8; minified source (`.min.` in the name, or a line over 4,096
bytes; JSON is exempt, since a one-line JSON file is ordinary); JSON that
does not parse; source with brackets nested more than 128 deep; symbolic
links; FIFOs, devices and other special files; names that are not UTF-8.

**Directories left out by name**, each listed with its reason:

- `.git`, `.hg`, `.svn`, wherever they are (version control);
- dependencies and build output only next to what makes them:
  `node_modules`, `dist`, `build`, `.next`, `.nuxt`, `coverage`,
  `jspm_packages` next to `package.json` or a JavaScript lockfile;
  `dist` and `build` also next to `pyproject.toml`, `setup.py` or
  `setup.cfg`; `target` next to `Cargo.toml` or `Cargo.lock`; `vendor` next
  to `go.mod`, `composer.json` or `Gemfile` (or their lockfiles);
  `bower_components` next to `bower.json`; `.tox` next to `tox.ini`;
  `.venv` and `venv` when they hold `pyvenv.cfg`.

Anything else is read: `src/auth/build/` with nothing beside it that
explains it is source, and a `node_modules` that no manifest explains is
scanned. `.gitignore` is not read: `.env` files are usually ignored by git,
and they are where an algorithm is set.

Every file is opened without following a symbolic link and without
blocking, and must be a regular file once open, so a link or a FIFO put in
place of a file is refused, not read. At most 100,000 directory entries are
visited and 1 GiB read (`--max-files`, `--max-bytes`); every entry and
every byte counts. A scan that reaches a bound stops, says so, and exits 3
unless it found something. Nothing found is run or loaded, and no network
is used.

Test code is read: a test that verifies RS256 tokens uses RS256. Leave a
directory out with `exclude` (below) if you do not want it scanned.

### Suppressing a finding

When a finding is a decision you have made, record it in a suppression
file:

```toml
# Paths are relative to the scanned directory, with `/`.
exclude = ["tests/fixtures/"]          # not walked; listed in the report

[[suppress]]
path = "legacy/"                       # a file, or a directory ending in /
algorithm = "RS256"
reason = "Partner tokens until the partner migrates (ticket SEC-42, review 2027-06)"

[[suppress]]
path = "src/partner.ts"
algorithm = "ES256"
line = 12                              # optional
reason = "Verifies the bank's ES256 tokens; tracked in SEC-57"
```

`reason` is required. Control, bidirectional and invisible format
characters are refused in every value. A suppressed finding stays in the
report, under "suppressed" with its reason, and in the CBOM, marked as
such; it does not count for the exit status unless `--strict`. A
suppression that matches nothing is reported as stale, with a warning.
Errors in the file name a line and a column and never repeat the file's
text.

**Where the file comes from matters.** By default the scan reads
`.latticegate-scan.toml` from the scanned directory. That file is part of
the tree it governs: whoever can change the tree (a pull request, a
dependency update) can change it, suppress a finding, or exclude a
directory. So the report always says which file was used, how many findings
it suppressed and which paths it excluded, and an exclusion makes the scan
incomplete. The file must be a regular file of the tree: a symbolic link
there is refused, not followed.

| Option | Effect |
| --- | --- |
| (none) | `.latticegate-scan.toml` of the scanned directory, if there is one |
| `--suppressions FILE` | this file instead (links followed: it is yours); the tree's file is not read. A file inside the scanned tree is used, with a warning that it is not pinned. |
| `--no-suppression-file` | no suppression file at all |
| `--strict` | anything that changes what the scan saw fails it: a suppressed finding counts as a finding (exit 1); an excluded path, a stale suppression or a file in scope not read exits 3 (`strict_failures` in `--json` says which) |

### Exit status of `scan code`

| Status | Meaning |
| --- | --- |
| 0 | Nothing classical found in what was read. Check `complete` and the lists of what was not read. |
| 1 | Findings: a classical algorithm in use, or a verification call that names none (suppressed ones do not count, except with `--strict`). |
| 2 | Bad arguments (an unknown profile, an invalid date, `--suppressions` with `--no-suppression-file`). |
| 3 | Could not scan: the path does not exist or cannot be read, the suppression file is invalid (`invalid-suppressions`), a file or directory could not be read, or a bound was reached, and nothing was found. With `--strict` also: a path excluded, a stale suppression, a file in scope not read. |
| 4 | `--cbom` exists (`file-exists`), or lies inside the scanned directory (`cbom-inside-scanned-tree`); `--force` overrides both. |
| 5 | The CBOM could not be written. |

A scan that found something exits 1 even when it is incomplete, and says
it is incomplete. The CBOM is never written into the scanned directory
unless `--force`: a directory of the tree may be a link that sends it
elsewhere, so a path inside the tree, as written or once links are
resolved, is refused.

## Scan a TLS endpoint

```console
$ latticegate scan tls 127.0.0.1:58723 --server-name localhost --ca ca.pem
latticegate scan tls 127.0.0.1:58723 (address 127.0.0.1:58723, name localhost; profile pq-web, 2026-12-09)

protocol:      TLS 1.3, TLS13_AES_128_GCM_SHA256
               pq-web: allowed
key exchange:  X25519MLKEM768 (hybrid)
               a post-quantum group was offered first and chosen
               pq-web: allowed
signature:     ecdsa_secp256r1_sha256, judged as ES256 (classical, quantum-vulnerable), verified
               pq-web: denied (quantum-vulnerable and not tolerated by this profile)
certificate:   CN=localhost (EC P-256)
               issued by CN=latticegate scan test CA, signed with ecdsa-with-SHA256 (classical); signature verified with the next certificate's key
               valid 1975-01-01T00:00:00Z to 4096-01-01T00:00:00Z; trusted for localhost by the CA file ca.pem
               pq-web: denied (quantum-vulnerable and not tolerated by this profile)
  chain 2:    CN=latticegate scan test CA (EC P-256)
               issued by CN=latticegate scan test CA, signed with ecdsa-with-SHA256 (classical); signature self-signed: verified with its own key
               pq-web: denied (quantum-vulnerable and not tolerated by this profile)

3 findings: ecdsa_secp256r1_sha256 (signature), ecdsa-with-SHA256 (certificate 1 of 2) (certificate), ecdsa-with-SHA256 (certificate 2 of 2) (certificate).

handshakes:
  1. offered X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024, MLKEM512, x25519, secp256r1, secp384r1: TLS 1.3, X25519MLKEM768

A scan that finds nothing is not evidence that nothing is there. [...]
```

(A loopback server of the test suite, `tools/tls-test-servers`, scenario
`hybrid`, on 2026-12-09.) The key exchange is a hybrid; the endpoint still
authenticates with ECDSA, and both presented certificates are signed with
it: three findings.

### What it does

It resolves the name within `--timeout` (a resolver that does not answer
is left behind), tries the addresses in the order the resolver gives them,
and scans the first that accepts a connection; the report names it and
lists the others (`addresses` in `--json`). It makes a TLS handshake and
nothing after it (no request, no data), and closes it. The first handshake
offers what a post-quantum client offers: the hybrid groups of RFC 10024
first, then ML-KEM, then the classical groups, with key shares for
X25519MLKEM768 and X25519. If the endpoint chooses a classical group, a
second handshake to the same address offers the post-quantum groups alone,
and the report says which of these it is:

- `a post-quantum group was offered first and chosen`;
- `... offered alone, one was accepted: the endpoint prefers a classical group`
  (it can do better; its configuration puts classical first);
- `... offered alone, they were refused (handshake_failure): the endpoint
  negotiates none`: only a `handshake_failure` or `insufficient_security`
  alert means this;
- `... a second handshake offering them alone did not complete (why), so
  whether the endpoint supports one is not known`: any other alert, a
  timeout or a closed connection (`post_quantum_supported` is then `null`
  in `--json`, and the alert is in `handshakes[1].error.alert`).

A HelloRetryRequest (the endpoint asked for another key share) is reported.
A TLS 1.2 endpoint is reported with its ECDHE group and its signature, and
no second handshake: TLS 1.2 has no post-quantum group. An endpoint that
speaks only TLS 1.1 or older, RSA key transport or CBC cipher suites refuses
the handshake, and the scan says it could not scan it.

**The endpoint must prove it holds the certificate's key.** The handshake
signature (CertificateVerify in TLS 1.3, ServerKeyExchange in TLS 1.2) is
verified with the leaf certificate's key. If it does not verify, or this
scanner cannot check it (ECDSA P-521 and Ed448 are offered so that such
endpoints are seen, but not verified), nothing the endpoint presented is
authenticated: the report says `COULD NOT VERIFY`, makes no trust
statement, and the scan exits 3, never 0.

**Every certificate presented is judged**, not only the leaf: each one's
signature algorithm (RSASSA-PSS with its parameters read: SHA-256, -384 or
-512 with MGF1 of the same hash and a salt of the hash's length, judged as
PS256, PS384 or PS512; other parameters are reported as classical and
unjudged), and how its signature was checked: with the next certificate's
key, as self-signed, through the trust anchor, or not. Then the leaf is
checked against the operating system's trust store, or against the CA
certificates of `--ca FILE` (for an internal PKI), for the host name or
`--server-name NAME`. The result is reported; it never stops the scan.

Names from certificates are printed in RFC 4514 form: `,`, `+`, `"`, `\`,
`<`, `>`, `;` and `=` are escaped, and control, bidirectional and format
characters are written as hex pairs (`\1B`), so a certificate cannot
rewrite the terminal or pass one attribute off as two.

| Option | Default |
| --- | --- |
| `--server-name NAME` | the host: the name sent in SNI and checked in the certificate |
| `--ca FILE` | the system's trust store |
| `--timeout SECONDS` | 10, for resolving, for the connection and for each handshake (1 to 120); at most 1 MiB is received per handshake |
| `--profile NAME`, `--date YYYY-MM-DD` | `pq-web`, today |

The scanner's own TLS stack is rustls with a pure-Rust provider: the
first-party ML-KEM for the hybrid and ML-KEM groups, RustCrypto and dalek
for the rest ([ADR 0020](decisions/0020-scan.md) lists what each
verification checks).

### What a finding is

| Kind | When |
| --- | --- |
| `key-exchange` | the negotiated group is classical (`x25519`, `secp256r1`, `secp384r1`) |
| `signature` | the endpoint's handshake signature is classical (`ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256` …) |
| `certificate` | a presented certificate is signed with a classical algorithm (`sha256WithRSAEncryption`, `ecdsa-with-SHA256` …); one finding per certificate, with its position in the chain |

Signature schemes are judged as the JOSE algorithm with the same primitive,
curve and hash (`ecdsa_secp256r1_sha256` as ES256, `rsa_pss_rsae_sha256` as
PS256), the group for key establishment, and the version with the
profile's TLS rule. A profile that denies TLS 1.2, or allows a classical
group until a date, changes the judgement shown, not the exit status.

### Exit status of `scan tls`

| Status | Meaning |
| --- | --- |
| 0 | The handshake signature verified, and nothing classical: a post-quantum or hybrid group, a post-quantum handshake signature, post-quantum signatures on every certificate presented. |
| 1 | Findings: a classical group, handshake signature or certificate signature. |
| 2 | Bad arguments, or a build without `scan-tls` (`feature-not-enabled`). |
| 3 | Could not scan: `resolve-failed`, `connection-failed`, `timeout`, `connection-closed`, `not-tls`, `tls-refused`, `tls-handshake-failed`; or the handshake completed but its signature did not verify or could not be checked (a full report, with `signature.verified: false`). |
| 4 | `--cbom` exists (use `--force`). |
| 5 | The CBOM could not be written. |

## JSON and the CBOM

`--json` prints one object, the command-line tool's envelope (`schema`,
`command`, `ok`, `exit_code`, `warnings`) with the members the
[command-line tool's README](../crates/cli/README.md#json-output) lists for
`scan code` and `scan tls`. Strings in JSON are exact (a file name with a
control character is escaped by JSON itself); the human report and the
warnings escape such characters as `\u{1B}`.

`--cbom FILE` writes CycloneDX 1.7 JSON (`-` for standard output; the
report then goes to standard error). Each classical algorithm found in code
is one `cryptographic-asset` component, and every place it was found is an
entry of `evidence.occurrences` with `location`, `line` and `symbol`; a
suppressed occurrence is marked (`latticegate:suppressed-occurrence`). The
document's `metadata.properties` say how complete it is:
`latticegate:complete`, the counts of suppressed findings, excluded paths,
files not read and directories not entered, the file that excluded paths
(`latticegate:excluded-by`), and one property per path
(`latticegate:excluded`, `latticegate:not-read` as `reason: path`,
`latticegate:skipped-directory`). A TLS scan writes a `protocol` component
(TLS, its version, the cipher suite with `tlsGroups` and
`tlsSignatureSchemes`) and components for the group, the signature, the
record protection, and every certificate presented with its public key and
chain position. The profile's judgement is in `properties`;
`certificationLevel` is `none`. The test suite validates every CBOM it
makes against the CycloneDX 1.7.2 schema.

## In CI

A pull request can change `.latticegate-scan.toml` along with the code it
governs. In CI, take the suppression file from the base branch, which the
pull request cannot change, and write the CBOM outside the checkout:

```yaml
- name: No classical algorithm in use
  run: |
    git show origin/main:.latticegate-scan.toml > "$RUNNER_TEMP/scan.toml" \
      || : > "$RUNNER_TEMP/scan.toml"
    latticegate scan code . --strict \
      --suppressions "$RUNNER_TEMP/scan.toml" \
      --cbom "$RUNNER_TEMP/cbom.cdx.json"
```

(Fetch the base branch first, `actions/checkout` with `fetch-depth: 0`. An
empty file suppresses nothing.) Exit status 1 fails the step when a
classical algorithm is in use, or a verification call names none; status 3
fails it when the scan could not read everything or, with `--strict`, when
a path was excluded, a suppression is stale or a file in scope was not
read. Without `--suppressions`, a pull request that adds an `exclude` or a
`[[suppress]]` entry to the tree's own file passes; the report still says
so. Keep the CBOM as a build artifact to track the inventory over time.
