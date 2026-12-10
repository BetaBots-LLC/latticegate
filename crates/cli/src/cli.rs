//! The command line: every command, flag and help text.

use std::ffi::OsString;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::keys::KeyFormat;

/// Post-quantum keys, signatures and tokens from the command line.
#[derive(Debug, Parser)]
#[command(
    name = "latticegate",
    version,
    about = "Post-quantum keys, signatures, JSON Web Tokens, policy profiles and token size checks",
    long_about = "\
latticegate generates ML-DSA (FIPS 204) and ML-KEM (FIPS 203) keys (and, built
with the `slh-dsa` feature, SLH-DSA (FIPS 205) keys for detached signatures),
signs and verifies with them, issues and verifies ML-DSA JSON Web Tokens (RFC 9964),
explains what a policy profile allows, checks before production whether
post-quantum tokens fit through cookies, proxies and API gateways, and finds
the classical (quantum-vulnerable) signatures a codebase or a TLS endpoint
still uses.

Every default is the safe one: post-quantum algorithms only, hedged signing
with fresh randomness from the operating system, private keys stored as seeds
in files only their owner can read (on Unix; on Windows a file keeps its
folder's permissions), and allow-lists taken from a named policy profile
(pq-web unless you name another).",
    after_long_help = concat!("\
GETTING STARTED
    latticegate keygen --out issuer.jwk
    echo '{\"iss\":\"https://id.example.com\",\"sub\":\"user-123\",\"aud\":\"orders-api\"}' > claims.json
    latticegate jwt sign --key issuer.jwk --claims claims.json > token.jwt
    latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com \\
        --audience orders-api token.jwt
    latticegate doctor --transport cookie

OUTPUT
    Results go to standard output, warnings and errors to standard error.
    With --json, standard output carries exactly one JSON object, whatever
    happens, with \"schema\": 1, \"command\", \"ok\" and \"exit_code\" members;
    the README documents the members of each command. When data goes to
    standard output (--out -), the summary goes to standard error; with
    --json, --out - is refused, because the report already carries the data.
    A command that writes several files writes all of them or none: if one
    is refused or fails, the files it already wrote are removed.

", "\
EXIT STATUS
    0   Success: the key was written, the signature or token is valid, the
        algorithm is allowed, the token fits every limit.
    1   A negative answer: the signature or token is invalid, the policy
        denies the algorithm, the token exceeds a limit, or `scan` found a
        classical algorithm in use.
    2   The command line is wrong.
    3   An input could not be read or is malformed (missing file, corrupt
        key, invalid JSON, a key of the wrong algorithm), or `scan` could
        not scan.
    4   Refused for safety: secret output to a terminal, or overwriting an
        existing file, without --force-terminal or --force.
    5   The operating system failed: the random source, or writing output.

STATUS
    Experimental. The ML-DSA (FIPS 204) and ML-KEM (FIPS 203)
    implementations underneath are tested against the NIST ACVP, Wycheproof
    and C2SP CCTV vectors, but they have not been independently audited and
    are not a FIPS 140-3 validated module. Do not rely on them to protect
    production secrets yet. `latticegate info` reports what is running."),
    propagate_version = true,
    subcommand_required = true,
    arg_required_else_help = true
)]
pub(crate) struct Cli {
    /// Print one JSON object on standard output instead of text.
    ///
    /// The object always has "schema": 1, "command", "ok" and "exit_code";
    /// errors add an "error" object with "code", "message" and "hint". The
    /// members of each command are documented in the README and do not
    /// change within schema 1.
    #[arg(long, global = true)]
    pub(crate) json: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Show the version, the cryptographic backend and its maturity, and what this build supports.
    #[command(long_about = "\
Show the version of this tool, the cryptographic backend in use and its
maturity, the algorithms and Cargo features of this build, and the libraries
the backend is built from.

The backend today is always `native`: this project's own ML-DSA and ML-KEM
implementations, labelled \"experimental — unaudited\". They are not FIPS
140-3 validated; if you need validated cryptography, see docs/compliance.md.",
        after_long_help = concat!("EXAMPLES\n    latticegate info\n    latticegate info --json | jq .backend\n\n", "\
EXIT STATUS
    0   Always, unless writing the output fails (5)."))]
    Info,

    #[command(about = "Generate a post-quantum key pair (ML-DSA-65 unless you choose another)")]
    Keygen(KeygenArgs),

    #[command(
        about = "Sign a file or standard input with ML-DSA or SLH-DSA (a detached signature)"
    )]
    Sign(SignArgs),

    #[command(
        about = "Verify a detached ML-DSA or SLH-DSA signature over a file or standard input"
    )]
    Verify(VerifyArgs),

    /// Encapsulate and decapsulate ML-KEM shared secrets, for testing integrations.
    #[command(subcommand)]
    Kem(KemCommand),

    /// Issue, verify and inspect ML-DSA JSON Web Tokens (RFC 9964).
    #[command(subcommand)]
    Jwt(JwtCommand),

    /// Derive a JWK thumbprint or the public JWK from a key file.
    #[command(subcommand)]
    Jwk(JwkCommand),

    /// List, show and query the built-in policy profiles.
    #[command(subcommand)]
    Policy(PolicyCommand),

    #[command(
        about = "Check whether tokens fit through cookies, proxies and gateways, before production"
    )]
    Doctor(DoctorArgs),

    /// Find classical (quantum-vulnerable) signatures and key exchange in code and on TLS endpoints.
    #[command(subcommand)]
    Scan(ScanCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ScanCommand {
    /// Find the token and signature algorithms a codebase uses, with file and line.
    #[command(
        long_about = "\
Find the token and signature algorithms a codebase uses, and judge each
classical (quantum-vulnerable) one against a policy profile (pq-web unless
you name another). Read-only: nothing found is executed, imported or loaded,
and no network is used.

What is a finding: an exact algorithm name (RS256, ES256, EdDSA, RSA-OAEP ...)
bound to a use. An argument of a call of jsonwebtoken or jose (JavaScript and
TypeScript), PyJWT, golang-jwt or the Rust jsonwebtoken crate; the `alg` or
the key type of a JWK; or the value (or default value) of a setting named alg,
algorithm or algorithms (or ending in one) in JSON, YAML, TOML, env, INI and
properties files, or in source code. Also a finding: a jsonwebtoken, jose or
golang-jwt verification call that names no algorithm (kind `unpinned`).
Each has a confidence: high, or medium for a setting outside a known library
call or with a name that only ends in alg. Not reported: names in comments,
documentation, test names, lockfiles and bare strings; post-quantum (ML-DSA)
and symmetric (HS256) algorithms.

Version control is never entered; node_modules, dist, build, target, vendor
and the like only where a manifest next to them explains them (package.json,
Cargo.toml, go.mod ...); every directory left out is listed. Files and
directories are opened without following symbolic links; .gitignore is not
read. Files in scope that are not read (too large, minified, binary, links)
are listed and make the scan incomplete.

Suppress a finding, with a reason the report shows, in .latticegate-scan.toml.
That file is part of the scanned tree: whoever changes the tree changes it.
In CI, pass --suppressions FILE from outside the tree (or
--no-suppression-file) and --strict (see docs/scan.md).

A scan that finds nothing is not evidence that nothing is there.",
        after_long_help = concat!("\
EXAMPLES
    latticegate scan code .
    latticegate scan code services/auth --profile nist-default --cbom /tmp/auth.cdx.json
    latticegate scan code . --strict --suppressions \"$RUNNER_TEMP/scan.toml\"
    latticegate scan code . --json | jq '.findings[] | [.file, .line, .algorithm]'

", "\
EXIT STATUS
    0   Nothing classical found in what was read (see `complete` and the
        lists of what was not read).
    1   Findings: a classical algorithm in use, or a verification call that
        names none (suppressed ones do not count, except with --strict).
    2   Bad arguments (unknown profile, invalid date).
    3   Could not scan: the path does not exist or cannot be read, the
        suppression file is invalid, a file or directory could not be read,
        or a --max-files or --max-bytes bound was reached, and nothing was
        found. With --strict also: a path excluded, a stale suppression, or
        a file in scope not read.
    4   --cbom exists, or lies inside the scanned directory (use --force).
    5   The CBOM could not be written.")
    )]
    Code(ScanCodeArgs),

    /// Report the key exchange and signature a TLS endpoint negotiates.
    #[command(
        long_about = "\
Connect to a TLS endpoint, make a handshake and nothing after it, and report
the protocol version, the key-exchange group and the signature algorithm it
negotiated, whether a post-quantum hybrid group was offered and chosen, and
every certificate it presented; each is judged against a policy profile
(pq-web unless you name another). The judgements are reported; the exit
status says only whether something classical was found, under any profile.

The name is resolved within --timeout; the addresses are tried in order and
the first that accepts a connection is scanned (the report names it). The
first handshake offers the hybrid groups first (X25519MLKEM768,
SecP256r1MLKEM768, SecP384r1MLKEM1024), then ML-KEM, then the classical
groups, as a post-quantum client would. If the endpoint chooses a classical
group, a second handshake to the same address offers the post-quantum groups
only: a handshake_failure or insufficient_security alert means it negotiates
none; anything else leaves that unknown.

The handshake signature must verify with the certificate's key: if it does
not, or cannot be checked, nothing the endpoint presented is authenticated,
no trust statement is made, and the scan is not clean (exit status 3). The
certificate is then checked against the operating system's trust store (or
--ca) and the result reported, never required. Names from certificates are
printed in RFC 4514 form with control characters escaped.

Built with the `scan-tls` feature (the prebuilt binaries are). A scan that
finds nothing is not evidence that nothing is there.",
        after_long_help = concat!("\
EXAMPLES
    latticegate scan tls example.com
    latticegate scan tls 10.0.0.5:8443 --server-name api.internal --ca internal-ca.pem
    latticegate scan tls example.com --cbom example.cdx.json --json

", "\
EXIT STATUS
    0   The handshake signature verified and nothing classical was found:
        a post-quantum or hybrid key exchange, a post-quantum handshake
        signature and post-quantum signatures on every certificate presented.
    1   Findings: a classical key exchange, handshake signature or
        certificate signature (the profile's judgement does not change this).
    2   Bad arguments, or a build without the `scan-tls` feature.
    3   Could not scan: the name did not resolve within the timeout, no
        address accepted a connection, the handshake timed out, the endpoint
        does not speak TLS or refused everything this scanner offers; or the
        handshake completed but its signature did not verify or could not be
        checked (the full report is printed).
    4   --cbom exists (use --force).
    5   The CBOM could not be written.")
    )]
    Tls(ScanTlsArgs),
}

/// Options both scans have.
#[derive(Debug, Args)]
pub(crate) struct ScanCommonArgs {
    /// The profile findings are judged against. Default: pq-web.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// The date to judge on, YYYY-MM-DD. Default: today (UTC).
    #[arg(long, value_name = "DATE")]
    pub(crate) date: Option<String>,

    /// Also write a cryptographic bill of materials (CycloneDX 1.7 JSON) to this file; - for standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) cbom: Option<OsString>,

    /// Replace --cbom if it exists.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ScanCodeArgs {
    /// The directory (or one file) to scan.
    #[arg(value_name = "PATH", default_value = ".")]
    pub(crate) path: OsString,

    #[command(flatten)]
    pub(crate) common: ScanCommonArgs,

    /// The suppression file, from outside the scanned tree to pin it. Default: .latticegate-scan.toml in PATH.
    #[arg(long, value_name = "FILE", conflicts_with = "no_suppression_file")]
    pub(crate) suppressions: Option<OsString>,

    /// Do not read PATH/.latticegate-scan.toml: report every finding.
    #[arg(long)]
    pub(crate) no_suppression_file: bool,

    /// Exit non-zero for anything that changed what was scanned: a suppressed finding (1); an exclusion, a stale suppression, a file in scope not read (3).
    #[arg(long)]
    pub(crate) strict: bool,

    /// Visit at most this many directory entries (files and directories).
    #[arg(long, value_name = "N", default_value_t = 100_000, value_parser = clap::value_parser!(u64).range(1..=10_000_000))]
    pub(crate) max_files: u64,

    /// Read at most this many bytes in all (every byte read counts).
    #[arg(long, value_name = "BYTES", default_value_t = 1 << 30, value_parser = clap::value_parser!(u64).range(1..=1 << 40))]
    pub(crate) max_bytes: u64,
}

#[derive(Debug, Args)]
pub(crate) struct ScanTlsArgs {
    /// The endpoint: HOST or HOST:PORT, an IPv6 address in brackets (`[::1]:8443`). Default port: 443.
    #[arg(value_name = "HOST:PORT")]
    pub(crate) target: String,

    #[command(flatten)]
    pub(crate) common: ScanCommonArgs,

    /// The name sent in SNI and checked in the certificate. Default: HOST.
    #[arg(long, value_name = "NAME")]
    pub(crate) server_name: Option<String>,

    /// Check the certificate against the CA certificates in this PEM file instead of the system's.
    #[arg(long, value_name = "FILE")]
    pub(crate) ca: Option<OsString>,

    /// Seconds to wait for the connection and for each handshake.
    #[arg(long, value_name = "SECONDS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub(crate) timeout: u64,
}

/// Options for commands that write files.
#[derive(Debug, Args, Clone, Copy)]
pub(crate) struct WriteFlags {
    /// Replace output files that already exist.
    ///
    /// Without it, an existing file is never overwritten. With it, the file
    /// is replaced atomically, and on Unix a private key file gets
    /// owner-only permissions again whatever the old file had.
    #[arg(long)]
    pub(crate) force: bool,

    /// Allow secret output (a private key or shared secret) on a terminal.
    ///
    /// Secrets are refused on a terminal because terminals keep
    /// scrollback, and screens are recorded and shared. Writing to a file or
    /// a pipe needs no flag.
    #[arg(long)]
    pub(crate) force_terminal: bool,
}

#[derive(Debug, Args)]
#[command(
    long_about = "\
Generate a post-quantum key pair and write the private key and the public key
to two files.

The private key is its seed (32 bytes for ML-DSA, 64 for ML-KEM, 48 to 96 for
SLH-DSA; an SLH-DSA PEM file holds the 4n-byte key of RFC 9909, which begins
with the seed), stored in the chosen format in a file created with owner-only permissions (0600 on
Unix). The public key goes next to it: `key.jwk` gets `key.pub.jwk`, `key.pem`
gets `key.pub.pem`. Neither file is overwritten unless you pass --force.

The private key is never printed to a terminal. `--out -` writes it to
standard output only when that is a file or a pipe, or with --force-terminal.

Keys come from the operating system's random source, and each new key pair is
checked by using it once (a pairwise-consistency test).",
    after_long_help = concat!("\
EXAMPLES
    Make a signing key for JSON Web Tokens (ML-DSA-65, JWK):
        latticegate keygen --out issuer.jwk

    Make the key a profile asks for (ML-DSA-87 under cnsa2-strict):
        latticegate keygen --profile cnsa2-strict --out cnsa.jwk

    PEM files (PKCS#8, seed form; SubjectPublicKeyInfo):
        latticegate keygen --alg ML-DSA-44 --format pem --out signer.pem

    An ML-KEM key pair for testing an integration:
        latticegate keygen --alg ML-KEM-768 --out receiver.pem

    An SLH-DSA key for signing releases (with the `slh-dsa` feature; PEM):
        latticegate keygen --alg SLH-DSA-SHAKE-128s --out release-signer.pem

    Straight into a secret manager, without a file:
        latticegate keygen --out - --public-out issuer.pub.jwk | vault kv put secret/issuer key=-

ALGORITHMS
    ML-DSA-44, ML-DSA-65 (default), ML-DSA-87     signatures, FIPS 204
    ML-KEM-512, ML-KEM-768, ML-KEM-1024          key encapsulation, FIPS 203
    X-Wing                                       with the `hybrid` feature;
                                                 draft-pinned (see `info`)
    SLH-DSA-SHAKE-128s, -128f, -192s, -192f,     signatures, FIPS 205, with the
    -256s, -256f                                 `slh-dsa` feature; detached
                                                 signatures only (no JWK or JWT)

", "\
EXIT STATUS
    0   The key pair was written.
    1   --profile does not allow the algorithm given with --alg.
    2   Bad arguments (an unknown algorithm, JWK for an ML-KEM or SLH-DSA key,
        an algorithm this build does not include).
    4   An output file exists (use --force), or the private key would go to
        a terminal (use --force-terminal).
    5   The random source failed, or a file could not be written.")
)]
pub(crate) struct KeygenArgs {
    /// The algorithm. Default: ML-DSA-65, or the profile's default with --profile.
    ///
    /// Names are exact: ML-DSA-44, ML-DSA-65, ML-DSA-87, ML-KEM-512,
    /// ML-KEM-768, ML-KEM-1024 (X-Wing with the hybrid feature;
    /// SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f with the slh-dsa
    /// feature).
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    /// Take the default algorithm from this policy profile, and refuse an --alg it does not allow.
    ///
    /// See `latticegate policy list`.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// The file format: jwk (ML-DSA only), pem or hex.
    ///
    /// Default: jwk for ML-DSA keys (ready for `jwt sign`), pem for SLH-DSA
    /// and ML-KEM keys. Hex files do not record the algorithm; loading one
    /// needs --alg.
    #[arg(long, value_enum, value_name = "FORMAT")]
    pub(crate) format: Option<KeyFormat>,

    /// Where to write the private key: a file (created 0600 on Unix), or - for standard output.
    #[arg(long, value_name = "PATH")]
    pub(crate) out: OsString,

    /// Where to write the public key. Default: next to --out, as NAME.pub.EXT.
    ///
    /// Required when --out is -.
    #[arg(long, value_name = "PATH")]
    pub(crate) public_out: Option<OsString>,

    #[command(flatten)]
    pub(crate) write: WriteFlags,
}

/// A FIPS 204 context string, as text or hex.
#[derive(Debug, Args)]
pub(crate) struct ContextArgs {
    /// FIPS 204 context string, as UTF-8 text (at most 255 bytes).
    ///
    /// Leave it out unless your protocol defines one: JOSE, X.509 and TLS use
    /// the empty context. A signature made with one context verifies under no
    /// other, so signer and verifier must pass the same value.
    #[arg(long, value_name = "TEXT", conflicts_with = "context_hex")]
    pub(crate) context: Option<String>,

    /// FIPS 204 context string, as hex (at most 255 bytes).
    #[arg(long, value_name = "HEX")]
    pub(crate) context_hex: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    long_about = "\
Sign a file, or standard input, with pure ML-DSA (FIPS 204, Algorithm 2) and
write a detached signature.

Signing is hedged: fresh randomness from the operating system goes into every
signature, so signing the same file twice gives two different signatures that
are both valid. There is no deterministic mode. The message is streamed (FIPS
204's external-μ interface), so files of any size are signed in constant
memory; the result is an ordinary ML-DSA signature.

Without --out, the signature is printed as one line of Base64. With --out, the
raw signature bytes are written to the file.

With an SLH-DSA key (FIPS 205, Algorithm 22; the `slh-dsa` feature), the whole
message is read into memory first (FIPS 205 has no streaming interface), up to
1 GiB. Its signatures are 7,856 to 49,856 bytes, and the \"s\" parameter sets
take about half a second to a second per signature; a warning says so.",
    after_long_help = concat!("\
EXAMPLES
    latticegate sign --key signer.jwk --out release.tar.gz.sig release.tar.gz
    git archive HEAD | latticegate sign --key signer.pem > source.sig
    latticegate sign --key signer.jwk --context 'acme-firmware-v1' --out fw.sig fw.bin

", "\
EXIT STATUS
    0   The signature was written.
    3   The key or the message could not be read, or the key is not an
        ML-DSA or SLH-DSA private key.
    4   --out exists (use --force).
    5   The random source failed, or the signature could not be written.")
)]
pub(crate) struct SignArgs {
    /// The private key: JWK, PEM (PKCS#8), DER or hex (hex needs --alg); - for standard input.
    #[arg(long, value_name = "PATH")]
    pub(crate) key: OsString,

    /// The file to sign. Default: standard input (an empty standard input is signed, with a warning).
    #[arg(value_name = "FILE", default_value = "-")]
    pub(crate) file: OsString,

    /// Write the raw signature to this file instead of printing it as Base64.
    #[arg(long, value_name = "PATH")]
    pub(crate) out: Option<OsString>,

    /// The key's algorithm: required for hex keys, and checked against the key otherwise.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    #[command(flatten)]
    pub(crate) context: ContextArgs,

    /// Replace --out if it exists.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Debug, Args)]
#[command(
    long_about = "\
Verify a detached ML-DSA or SLH-DSA signature over a file, or standard input,
with a public key.

The signature file may hold the raw signature bytes, or the same bytes as Base64
or hex text. The context string must be the one the signer used. Pass the
public key: private keys are refused, because a verifier never needs one.",
    after_long_help = concat!("\
EXAMPLES
    latticegate verify --key signer.pub.jwk --signature release.tar.gz.sig release.tar.gz
    git archive HEAD | latticegate verify --key signer.pub.pem --signature source.sig

", "\
EXIT STATUS
    0   The signature is valid.
    1   The signature is not valid for this message, key and context.
    3   The key, signature or message could not be read, or the signature
        has the wrong length for the key's algorithm.")
)]
pub(crate) struct VerifyArgs {
    /// The public key: JWK, PEM (SubjectPublicKeyInfo), DER or hex (hex needs --alg).
    #[arg(long, value_name = "PATH")]
    pub(crate) key: OsString,

    /// The signature: raw bytes, Base64 or hex; - for standard input.
    #[arg(long, value_name = "PATH")]
    pub(crate) signature: OsString,

    /// The signed file. Default: standard input.
    #[arg(value_name = "FILE", default_value = "-")]
    pub(crate) file: OsString,

    /// The key's algorithm: required for hex keys, and checked against the key otherwise.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    #[command(flatten)]
    pub(crate) context: ContextArgs,
}

#[derive(Debug, Subcommand)]
pub(crate) enum KemCommand {
    /// Make a ciphertext and a shared secret for a public (encapsulation) key.
    #[command(
        long_about = "\
Encapsulate: from the receiver's public key, make a ciphertext to send to the
receiver and the 32-byte shared secret it will recover (FIPS 203,
Algorithm 20). The public key is validated first (FIPS 203, Section 7.2).

This is for testing integrations. The shared secret is written to a file
created with owner-only permissions (on Unix); `--secret-out -` writes it to
standard output as hex, which is refused on a terminal without
--force-terminal.",
        after_long_help = concat!("\
EXAMPLES
    latticegate keygen --alg ML-KEM-768 --out receiver.pem
    latticegate kem encapsulate --key receiver.pub.pem --ciphertext-out ct.bin --secret-out sender.secret
    latticegate kem decapsulate --key receiver.pem --ciphertext ct.bin --secret-out receiver.secret
    cmp sender.secret receiver.secret && echo same

", "\
EXIT STATUS
    0   The ciphertext and the shared secret were written.
    3   The public key could not be read or failed validation.
    4   An output file exists (use --force), or the secret would go to a
        terminal (use --force-terminal).
    5   The random source failed, or an output could not be written.")
    )]
    Encapsulate(EncapsulateArgs),

    /// Recover the shared secret from a ciphertext with the private (decapsulation) key.
    #[command(
        long_about = "\
Decapsulate: recover the shared secret from a ciphertext with the private key
(FIPS 203, Algorithm 21).

A ciphertext of the right length never fails: ML-KEM's implicit rejection
returns an unrelated secret for a modified ciphertext, so a mismatch shows up
only when the two secrets are compared or used. The ciphertext may be raw
bytes, Base64 or hex.",
        after_long_help = concat!("\
EXAMPLES
    latticegate kem decapsulate --key receiver.pem --ciphertext ct.bin --secret-out receiver.secret

", "\
EXIT STATUS
    0   The shared secret was written.
    3   The key or the ciphertext could not be read, or the ciphertext has
        the wrong length.
    4   --secret-out exists (use --force), or the secret would go to a
        terminal (use --force-terminal).
    5   The secret could not be written.")
    )]
    Decapsulate(DecapsulateArgs),
}

#[derive(Debug, Args)]
pub(crate) struct EncapsulateArgs {
    /// The receiver's public key: PEM (SubjectPublicKeyInfo), DER or hex (hex needs --alg).
    #[arg(long, value_name = "PATH")]
    pub(crate) key: OsString,

    /// Where to write the ciphertext (raw bytes), or - to print it as Base64.
    #[arg(long, value_name = "PATH")]
    pub(crate) ciphertext_out: OsString,

    /// Where to write the shared secret (raw bytes, file created 0600 on Unix), or - for hex on standard output.
    #[arg(long, value_name = "PATH")]
    pub(crate) secret_out: OsString,

    /// The key's algorithm: required for hex keys, and checked against the key otherwise.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    #[command(flatten)]
    pub(crate) write: WriteFlags,
}

#[derive(Debug, Args)]
pub(crate) struct DecapsulateArgs {
    /// The private key: PEM (PKCS#8), DER or hex (hex needs --alg); - for standard input.
    #[arg(long, value_name = "PATH")]
    pub(crate) key: OsString,

    /// The ciphertext: raw bytes, Base64 or hex; - for standard input.
    #[arg(long, value_name = "PATH")]
    pub(crate) ciphertext: OsString,

    /// Where to write the shared secret (raw bytes, file created 0600 on Unix), or - for hex on standard output.
    #[arg(long, value_name = "PATH")]
    pub(crate) secret_out: OsString,

    /// The key's algorithm: required for hex keys, and checked against the key otherwise.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    #[command(flatten)]
    pub(crate) write: WriteFlags,
}

#[derive(Debug, Subcommand)]
pub(crate) enum JwtCommand {
    /// Issue a token: sign a claims JSON file with an ML-DSA private key.
    #[command(
        long_about = "\
Issue a JSON Web Token: sign the claims in a JSON file with an ML-DSA private
key (RFC 9964), hedged, with the header {\"alg\", \"kid\", \"typ\": \"JWT\"}.

If the claims have no \"exp\", the token gets \"iat\" (now) and \"exp\" (now
plus --expires-in, five minutes by default), so a token never lives forever
by accident. --expires-in also replaces an \"exp\" the file has. The key ID is
the JWK's \"kid\", or else the key's RFC 7638 thumbprint, so `jwt verify` finds
the key in a JWK Set.

The token is printed on standard output (or written to --out, created 0600
on Unix).
A token is a credential: treat it like a password until it expires.",
        after_long_help = concat!("\
EXAMPLES
    echo '{\"iss\":\"https://id.example.com\",\"sub\":\"user-123\",\"aud\":\"orders-api\"}' > claims.json
    latticegate jwt sign --key issuer.jwk --claims claims.json > token.jwt

    An OAuth access token (RFC 9068), valid for 10 minutes:
        latticegate jwt sign --key issuer.jwk --claims claims.json --type at+jwt --expires-in 600

", "\
EXIT STATUS
    0   The token was written.
    1   --profile does not allow signing with the key's algorithm.
    3   The key or the claims could not be read (not a JSON object, a
        duplicate member, a non-integer exp).
    4   --out exists (use --force).
    5   The random source failed, or the token could not be written.")
    )]
    Sign(JwtSignArgs),

    /// Verify a token against a public JWK or JWK Set, with an algorithm allow-list, issuer and audience.
    #[command(
        long_about = "\
Verify a JSON Web Token and print its header and claims.

The token must be signed by a key you pass (a public JWK, a JWK Set, a PEM or
hex public key), with an algorithm in the allow-list, by the issuer you name,
for an audience you name, and be within its validity period (60 seconds of
clock-skew leeway by default). Keys embedded in the token or referenced by
URL (jwk, jku, x5u) are never used, and \"alg\": \"none\" is never accepted.

The allow-list is --alg if you give it; otherwise it comes from the profile
(--profile, default pq-web: ML-DSA-65 and ML-DSA-44), and the profile's
maximum token size (8000 bytes) applies. With both, every --alg must be one the
profile accepts. Classical algorithms (ES256, RS256 ...) are refused unless
you pass --accept-classical, which needs a build with the `classical` feature;
each classical acceptance is reported as quantum-vulnerable.

The token is read from a file or standard input, never from the command line,
so that it does not end up in your shell history.",
        after_long_help = concat!("\
EXAMPLES
    latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com \\
        --audience orders-api token.jwt

    Against the issuer's published JWK Set, CNSA 2.0 parameters only:
        curl -s https://id.example.com/jwks.json > jwks.json
        latticegate jwt verify --key jwks.json --profile cnsa2-strict \\
            --issuer https://id.example.com --audience orders-api token.jwt

    During a migration, also accept the issuer's existing ES256 tokens:
        latticegate jwt verify --key jwks.json --alg ML-DSA-65 --alg ES256 --accept-classical \\
            --issuer https://id.example.com --audience orders-api token.jwt

", "\
EXIT STATUS
    0   The token is valid.
    1   The token was rejected: malformed, algorithm not allowed, unknown
        issuer or key, wrong audience, expired, not yet valid, or a bad
        signature. The \"error.kind\" member of --json output says which.
    2   Bad arguments (no --audience and no --any-audience, an --alg the
        profile does not accept).
    3   The key file or the token file could not be read.")
    )]
    Verify(JwtVerifyArgs),

    /// Print a token's header and claims WITHOUT verifying anything.
    #[command(
        long_about = "\
Decode a JSON Web Token and print its header and claims, its algorithm, its
size, and its validity period in readable form.

NOTHING IS VERIFIED. The signature is not checked, and anyone can write a
token that says anything. Use this to debug, never to decide. To decide, use
`latticegate jwt verify`. The output says so on standard error, and --json
output has \"verified\": false.

The token is read from a file or standard input, never from the command line.",
        after_long_help = concat!("\
EXAMPLES
    latticegate jwt inspect token.jwt
    pbpaste | latticegate jwt inspect

", "\
EXIT STATUS
    0   The token was decoded (which says nothing about whether it is valid).
    3   The input is not a compact JWS (three base64url parts with a JSON
        header).")
    )]
    Inspect(JwtInspectArgs),
}

#[derive(Debug, Args)]
pub(crate) struct JwtSignArgs {
    /// The issuer's ML-DSA private key: JWK, PEM (PKCS#8), DER or hex (hex needs --alg).
    #[arg(long, value_name = "PATH")]
    pub(crate) key: OsString,

    /// The claims: a JSON object in a file, or - for standard input.
    #[arg(long, value_name = "PATH")]
    pub(crate) claims: OsString,

    /// Lifetime in seconds: sets "exp" to "iat" (or now) plus this. Default: 300 when the claims have no "exp".
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(i64).range(1..=31_536_000))]
    pub(crate) expires_in: Option<i64>,

    /// The "typ" header (RFC 8725, Section 3.11). Default: JWT. Access tokens use at+jwt (RFC 9068).
    #[arg(long = "type", value_name = "TYP")]
    pub(crate) typ: Option<String>,

    /// The "kid" header. Default: the JWK's kid, or the key's RFC 7638 thumbprint.
    #[arg(long, value_name = "KID")]
    pub(crate) kid: Option<String>,

    /// Refuse to sign unless this policy profile allows signing with the key's algorithm.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// The key's algorithm: required for hex keys, and checked against the key otherwise.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    /// Write the token to this file (created 0600 on Unix) instead of standard output; - is standard output.
    #[arg(long, value_name = "PATH")]
    pub(crate) out: Option<OsString>,

    /// Replace --out if it exists.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Debug, Args)]
pub(crate) struct JwtVerifyArgs {
    /// The trusted public key: a JWK, a JWK Set, PEM (SubjectPublicKeyInfo), DER or hex.
    #[arg(long, value_name = "PATH")]
    pub(crate) key: OsString,

    /// The token: a file holding it, or - for standard input.
    #[arg(value_name = "TOKEN_FILE", default_value = "-")]
    pub(crate) token: OsString,

    /// The issuer the token must name in "iss".
    #[arg(long, value_name = "ISS")]
    pub(crate) issuer: String,

    /// An audience this verifier accepts in "aud" (repeat for several).
    #[arg(long, value_name = "AUD", required_unless_present = "any_audience")]
    pub(crate) audience: Vec<String>,

    /// Accept any audience. Only for tokens that carry no "aud" by design.
    #[arg(long, conflicts_with = "audience")]
    pub(crate) any_audience: bool,

    /// An allowed algorithm (repeat for several). Default: the profile's.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Vec<String>,

    /// The policy profile that supplies the allow-list and the maximum token size. Default: pq-web.
    #[arg(long, value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// Also accept the classical algorithms in the allow-list (quantum-vulnerable; migration only).
    #[arg(long)]
    pub(crate) accept_classical: bool,

    /// Require this "typ" header, for example at+jwt.
    #[arg(long, value_name = "TYP")]
    pub(crate) require_type: Option<String>,

    /// Clock-skew leeway in seconds, at most 600.
    #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(i64).range(0..=600))]
    pub(crate) leeway: i64,

    /// Verify as if the time were this Unix time (seconds), to reproduce a past decision.
    #[arg(long, value_name = "UNIX_SECONDS")]
    pub(crate) now: Option<i64>,
}

#[derive(Debug, Args)]
pub(crate) struct JwtInspectArgs {
    /// The token: a file holding it, or - for standard input.
    #[arg(value_name = "TOKEN_FILE", default_value = "-")]
    pub(crate) token: OsString,
}

#[derive(Debug, Subcommand)]
pub(crate) enum JwkCommand {
    /// Print the RFC 7638 thumbprint of an ML-DSA key (the default "kid").
    #[command(
        long_about = "\
Print the JWK thumbprint (RFC 7638) of an ML-DSA key: SHA-256 over
{\"alg\",\"kty\":\"AKP\",\"pub\"} (RFC 9964, Section 6), base64url-encoded. The
private and the public key have the same thumbprint, so either file works;
nothing secret is printed. This is the \"kid\" that keygen and `jwt sign` use
when a JWK has none.",
        after_long_help = concat!("\
EXAMPLES
    latticegate jwk thumbprint issuer.pub.jwk
    latticegate jwk thumbprint signer.pem

", "\
EXIT STATUS
    0   The thumbprint was printed.
    3   The file is not an ML-DSA key.")
    )]
    Thumbprint(JwkThumbprintArgs),

    /// Print the public JWK (or a JWK Set) for an ML-DSA key file.
    #[command(
        long_about = "\
Print the public JWK of an ML-DSA key, from a private or public key file in
any format. With --set, print a JWK Set ({\"keys\": [...]}) ready to serve at
your jwks_uri. The \"kid\" is kept from a JWK file, or else is the thumbprint.",
        after_long_help = concat!("\
EXAMPLES
    latticegate jwk public issuer.jwk
    latticegate jwk public --set issuer.jwk > public/jwks.json
    latticegate jwk public signer.pem --out signer.pub.jwk

", "\
EXIT STATUS
    0   The public JWK was written.
    3   The file is not an ML-DSA key.
    4   --out exists (use --force).")
    )]
    Public(JwkPublicArgs),
}

#[derive(Debug, Args)]
pub(crate) struct JwkThumbprintArgs {
    /// The key file (private or public; JWK, PEM, DER or hex with --alg).
    #[arg(value_name = "KEY_FILE")]
    pub(crate) key: OsString,

    /// The key's algorithm: required for hex keys.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct JwkPublicArgs {
    /// The key file (private or public; JWK, PEM, DER or hex with --alg).
    #[arg(value_name = "KEY_FILE")]
    pub(crate) key: OsString,

    /// Print a JWK Set holding the key, instead of the bare JWK.
    #[arg(long)]
    pub(crate) set: bool,

    /// Write to this file instead of standard output; - is standard output (the summary then goes to standard error).
    #[arg(long, value_name = "PATH")]
    pub(crate) out: Option<OsString>,

    /// The key's algorithm: required for hex keys.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    /// Replace --out if it exists.
    #[arg(long)]
    pub(crate) force: bool,
}

/// What an algorithm is used for, in `policy check`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RoleArg {
    /// Accept a signature (a token, an assertion).
    Verify,
    /// Make a new signature.
    Sign,
    /// Key establishment (TLS key exchange, KEM encapsulation).
    KeyEstablishment,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyCommand {
    /// List the built-in policy profiles.
    #[command(
        long_about = "\
List the built-in policy profiles with their status and who they are for.

Profiles are this project's reading of published guidance (NSA CNSA 2.0,
NIST IR 8547, BSI, ANSSI, ...), with a citation for every rule. Adopting one
does not make a product compliant with, approved under, or certified against
any of the documents it cites. docs/profiles.md explains each.",
        after_long_help = "EXAMPLES\n    latticegate policy list\n\nEXIT STATUS\n    0   The list was printed."
    )]
    List,

    /// Show one profile in full: its rules, dates and sources.
    #[command(
        long_about = "\
Show a built-in profile: the key-establishment and signature algorithms it
allows (in order of preference), the classical algorithms it tolerates and
until when, its token and TLS rules, and every source it cites with a link.",
        after_long_help = "\
EXAMPLES
    latticegate policy show pq-web
    latticegate policy show nist-default --json | jq '.signatures'

EXIT STATUS
    0   The profile was printed.
    2   There is no built-in profile of that name."
    )]
    Show(PolicyShowArgs),

    /// Check whether an algorithm is allowed for a role under a profile on a date.
    #[command(
        long_about = "\
Decide whether an algorithm may be used for a role under a profile on a date
(today by default), and print the decision (allowed, deprecated or denied),
the reason and the sources behind it.

\"Deprecated\" means still accepted, with a warning, until the date shown.
Without --role, every role that applies to the algorithm is checked (verify
and sign for a signature algorithm). Dates follow the profile literally: with
\"deprecated after 2030-12-31\", the algorithm is plainly allowed on
2030-12-31 and deprecated from 2031-01-01.",
        after_long_help = concat!("\
EXAMPLES
    latticegate policy check ML-DSA-44
    latticegate policy check ES256 --profile nist-default --role verify --date 2031-01-01
    latticegate policy check RS256 --profile compat --fail-on-deprecated   # in CI

", "\
EXIT STATUS
    0   Allowed (or deprecated, without --fail-on-deprecated) for every role checked.
    1   Denied for a role checked (or deprecated, with --fail-on-deprecated).
    2   Unknown algorithm, profile or date.")
    )]
    Check(PolicyCheckArgs),
}

#[derive(Debug, Args)]
pub(crate) struct PolicyShowArgs {
    /// The profile: cnsa2-strict, cnsa2-transitional, nist-default, eu-hybrid, pq-web or compat.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
}

#[derive(Debug, Args)]
pub(crate) struct PolicyCheckArgs {
    /// The algorithm, as JOSE (ML-DSA-65, ES256), TLS (X25519MLKEM768) or KEM (ML-KEM-768) names it.
    #[arg(value_name = "ALG")]
    pub(crate) alg: String,

    /// The profile. Default: pq-web.
    #[arg(long, value_name = "NAME", default_value = "pq-web")]
    pub(crate) profile: String,

    /// The role. Default: every role that applies to the algorithm.
    #[arg(long, value_enum, value_name = "ROLE")]
    pub(crate) role: Option<RoleArg>,

    /// The date to decide on, YYYY-MM-DD. Default: today (UTC).
    #[arg(long, value_name = "DATE")]
    pub(crate) date: Option<String>,

    /// Treat "deprecated" as a failure (exit 1).
    #[arg(long)]
    pub(crate) fail_on_deprecated: bool,
}

/// How a token travels, in `doctor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum TransportArg {
    /// Authorization: Bearer TOKEN (RFC 6750).
    Bearer,
    /// A browser cookie: NAME=TOKEN; ATTRIBUTES.
    Cookie,
    /// Authorization: DPoP TOKEN, plus a DPoP proof header that embeds the public key (RFC 9449).
    Dpop,
}

#[derive(Debug, Args)]
#[command(
    long_about = "\
Compute the worst-case size of a token and compare it with the documented
default limits of browsers, nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS
(ALB, API Gateway, CloudFront), Cloudflare and HTTP/2 header compression, and
with the profile's own token rules. Every limit is printed with its source.

The worst case is taken over every JOSE signature algorithm the profile
accepts for verification on the date, because a verifier must be able to
receive any of them. With --alg, only that algorithm is measured, and only
the documented limits are checked.

Describe the token with --claims (the JSON you will sign; \"iat\" and \"exp\"
are added as `jwt sign` would) or --claims-bytes. Without either, a 369-byte
OIDC-style claims set is assumed. The header is assumed to be
{\"alg\",\"kid\",\"typ\":\"JWT\"} with a 43-character kid (a thumbprint).

The exit status gates CI: 1 if any limit marked \"error\" is exceeded.",
    after_long_help = concat!("\
EXAMPLES
    Will ML-DSA tokens fit in a cookie under pq-web?
        latticegate doctor --transport cookie

    Your own claims, sent as a DPoP-bound token, under the CNSA 2.0 profile:
        latticegate doctor --profile cnsa2-strict --claims claims.json --transport dpop

    One algorithm, with 2 KB of other request headers (cookies, tracing):
        latticegate doctor --alg ML-DSA-65 --other-headers-bytes 2048

", "\
EXIT STATUS
    0   The worst case is within every limit marked \"error\" (limits marked
        \"info\", such as the HTTP/2 table, may be exceeded and are reported).
    1   At least one \"error\" limit or profile rule is exceeded.
    2   Bad arguments (unknown profile or algorithm, a profile without JOSE
        algorithms).
    3   The claims file could not be read or is not a JSON object.")
)]
pub(crate) struct DoctorArgs {
    /// The profile whose accepted algorithms are measured. Default: pq-web.
    #[arg(long, value_name = "NAME", conflicts_with = "alg")]
    pub(crate) profile: Option<String>,

    /// Measure this one JOSE algorithm instead of a profile.
    #[arg(long, value_name = "ALG")]
    pub(crate) alg: Option<String>,

    /// The claims you will sign (a JSON object), or - for standard input.
    #[arg(long, value_name = "PATH", conflicts_with = "claims_bytes")]
    pub(crate) claims: Option<OsString>,

    /// The size of the claims JSON in bytes, instead of --claims.
    #[arg(long, value_name = "BYTES", value_parser = clap::value_parser!(u64).range(2..=10_000_000))]
    pub(crate) claims_bytes: Option<u64>,

    /// How the token travels.
    #[arg(long, value_enum, default_value = "bearer", value_name = "TRANSPORT")]
    pub(crate) transport: TransportArg,

    /// The cookie name, with --transport cookie.
    #[arg(long, value_name = "NAME", default_value = "session")]
    pub(crate) cookie_name: String,

    /// The cookie attributes the server sets, with --transport cookie (they count toward the 4096-byte limit).
    #[arg(
        long,
        value_name = "TEXT",
        default_value = "; Path=/; Secure; HttpOnly; SameSite=Lax"
    )]
    pub(crate) cookie_attributes: String,

    /// Total bytes of the request's other header lines (cookies, user agent, tracing ...).
    #[arg(long, value_name = "BYTES", default_value_t = 0)]
    pub(crate) other_headers_bytes: usize,

    /// Bytes of the request line ("GET /path HTTP/1.1"), for limits that count it.
    #[arg(long, value_name = "BYTES", default_value_t = 0)]
    pub(crate) request_line_bytes: usize,

    /// Length of the "kid" header value. Default: 43 (an RFC 7638 thumbprint).
    #[arg(long, value_name = "CHARS", default_value_t = 43)]
    pub(crate) kid_len: usize,

    /// RSA modulus assumed for RSA algorithms, in bits.
    #[arg(long, value_name = "BITS", default_value_t = 4096)]
    pub(crate) rsa_bits: u32,

    /// The date to evaluate the profile on, YYYY-MM-DD. Default: today (UTC).
    #[arg(long, value_name = "DATE")]
    pub(crate) date: Option<String>,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn command_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
