# Changelog

Notable changes to latticegate. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). All crates and the
npm package share one version number.

Before 1.0, a minor version may change public APIs. Every release is
**experimental and unaudited** until this file says otherwise; see
[docs/compliance.md](docs/compliance.md) for what each maturity label means.

## [Unreleased]

Nothing is published to crates.io or npm yet. The first release, 0.1.0, will
contain what is on `main`:

### Added

- `latticegate-mlkem`: ML-KEM-512/768/1024 (FIPS 203) in safe `no_std` Rust.
- `latticegate-mldsa`: ML-DSA-44/65/87 (FIPS 204): pure, HashML-DSA with all
  twelve pre-hash functions, and external μ.
- `latticegate-keccak`, `latticegate-ct`, `latticegate-rng`: SHA-3 and SHAKE
  (FIPS 202), constant-time helpers, and the random-source interface.
- `latticegate`: algorithms chosen at run time, PKIX key encodings (RFC 9881,
  RFC 9935), and X25519MLKEM768 (RFC 10024) and X-Wing behind the `hybrid`
  feature.
- `latticegate-jose`: ML-DSA JWS, JWT and JWK (RFC 9964), and a verifier that
  accepts classical and post-quantum tokens side by side during a migration.
- `latticegate-policy`: the profiles `cnsa2-strict`, `cnsa2-transitional`,
  `nist-default`, `eu-hybrid`, `pq-web` and `compat` as versioned data, a
  decision engine, and token size budgets.
- The `latticegate` command-line tool: `keygen`, `sign`, `verify`, `kem`,
  `jwt`, `jwk`, `policy`, `doctor`, `info`.
- The `latticegate` npm package: the same API in TypeScript on a WebAssembly
  build, for browsers, Node.js, Deno, Bun and Cloudflare Workers.
- A TanStack Start example with a complete post-quantum sign-in flow.
- Verification: pinned NIST ACVP, Wycheproof and C2SP CCTV vectors;
  differential tests against AWS-LC, RustCrypto, libcrux, `fips204`, Go and
  Node.js; Valgrind taint checks and a division-instruction scan on compiled
  binaries.

[Unreleased]: https://github.com/BetaBots-LLC/latticegate/commits/main
