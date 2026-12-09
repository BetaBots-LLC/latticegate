# Security policy

## Status

latticegate is **experimental and unaudited**. No release is supported for
protecting production secrets. See [docs/compliance.md](docs/compliance.md)
for what the project does and does not claim, and
[docs/threat-model.md](docs/threat-model.md) for what the cryptographic code is
designed to withstand.

## Reporting a vulnerability

Please report privately through GitHub: on the repository page choose
**Security → Report a vulnerability**, or go straight to
<https://github.com/BetaBots-LLC/latticegate/security/advisories/new>. Do
not open a public issue for a suspected vulnerability.

A good report includes the affected crate and version or commit, what an
attacker gains, and a way to reproduce it: a failing test, a test vector, a
disassembly excerpt with the target and compiler version, or a timing
measurement with its method.

We aim to acknowledge reports within 14 days. Fixes are developed in a private
advisory, credited to the reporter unless they prefer otherwise, and published
with a CVE identifier where one applies.

## What counts

In scope:

- wrong outputs: any disagreement with FIPS 203, FIPS 204, FIPS 202 or their
  official test vectors, or with RFC 9964 for tokens and keys;
- acceptance of malformed keys, ciphertexts, signatures or tokens;
- a branch, memory access, division or other operation whose behaviour
  depends on secret data, on a supported target and compiler;
- secrets that outlive their use where the code claims to erase them, or that
  appear in debug output, error messages or logs;
- panics or unbounded resource use on untrusted input;
- algorithm-confusion, downgrade or key-selection flaws in the token layer;
- a policy profile that allows something its cited source forbids;
- anything that makes the test suite pass when it should fail.

Out of scope, by the threat model: attacks that need physical access (power
or electromagnetic measurement, fault injection), attackers who can already
read the process's memory, and timing behaviour of the WebAssembly build
under a JavaScript engine. Reports in these areas are still welcome as
research; they are not treated as vulnerabilities.

## Hardening reports are welcome too

A compiler version, target or optimisation level on which the constant-time
checks fail is exactly what this project wants to hear about, even if no
attack is demonstrated.
