# Choose a policy profile

**Use it when** you have to decide which algorithms your issuers may sign
with and your verifiers may accept, and until when. A profile is a named
file of dated rules, each with a published source; latticegate answers
questions against it instead of leaving you to hand-pick algorithms. Every
question takes a date, so you can ask today what a profile rejects in 2031.

The profiles are the latticegate project's reading of published guidance
(NIST, NSA, BSI, ANSSI). Adopting one does not make a product compliant
with, approved under, or certified against any of the documents they cite;
`cnsa2-strict` does not make anything "CNSA 2.0 compliant". See
[profiles.md](../profiles.md).

| Profile | Pick it when |
| --- | --- |
| `pq-web` | An ordinary web product with no regulator, on a new deployment or at the end of a migration. ML-DSA-65 (default) or ML-DSA-44; nothing classical. |
| `compat` | An existing web product turning on post-quantum algorithms without breaking current clients: `pq-web` plus the classical algorithms you already use, on NIST IR 8547's schedule. A first step, not an end state. |
| `nist-default` | You follow U.S. civilian federal direction (NIST IR 8547, OMB M-26-15). |
| `cnsa2-strict` | U.S. national security systems that can run the CNSA 2.0 algorithms only: ML-DSA-87, ML-KEM-1024. |
| `cnsa2-transitional` | Migrating an existing national-security deployment, with a defined interim posture. |
| `eu-hybrid` | You follow BSI, ANSSI or the EU roadmap (experimental: it cannot yet express composite signatures). |

## TypeScript

```ts
import { policy, type PolicyUse, type ProfileName } from "latticegate";

// What each profile signs with by default and accepts.
for (const name of policy.profiles) {
  const { status, signatures } = await policy.describe(name);
  console.log(`${name.padEnd(19)} ${status.padEnd(13)} default ${signatures.default}; accepts ${signatures.allowed.join(", ")}`);
}

// One decision, with its reason, its date and the sources behind it.
const decision = await policy.check("nist-default", "ES256", "verify", { date: "2031-06-01" });
console.log(decision.message);
console.log(decision.decision, decision.until, decision.quantum, decision.basis.map((entry) => entry.id));

// What does a profile reject, or only tolerate, on a given date? Ask about everything you use.
const inUse: ReadonlyArray<readonly [string, PolicyUse]> = [
  ["ML-DSA-65", "sign"],
  ["ML-DSA-65", "verify"],
  ["ES256", "verify"],
  ["RS256", "verify"],
  ["X25519MLKEM768", "key-establishment"],
];

async function whatBreaks(profile: ProfileName, date: string): Promise<string[]> {
  const problems: string[] = [];
  for (const [algorithm, use] of inUse) {
    const d = await policy.check(profile, algorithm, use, { date });
    if (d.decision !== "allowed") problems.push(`${algorithm} for ${use}: ${d.decision}${d.until ? ` until ${d.until}` : ""} (${d.reasonText})`);
  }
  return problems;
}

for (const date of ["2026-12-31", "2031-01-01", "2036-01-01"]) {
  console.log(`compat on ${date}:`, await whatBreaks("compat", date));
}
console.log("pq-web today:", await whatBreaks("pq-web", new Date().toISOString().slice(0, 10)));
```

`decision` is `allowed`, `deprecated` (still accepted, with the last day in
`until`) or `denied`, with a `reason` and the `basis` (published sources).
`permitted` is true for the first two. Names are exact; a name outside the
registry (`"HS256"`, `"EdDSA"`) is an error, never "allowed by default".

Use the answer in configuration, not code: put the profile name in an
environment variable, checked against `policy.profiles` at start-up. The
middleware takes it directly (`requireAuth({ ..., profile: "cnsa2-strict" })`)
and accepts the ML-DSA algorithms the profile allows for verification on the
current date, re-evaluated each day; without `profile` or `algorithms` it
uses `pq-web` ([Protect an API](protect-an-api.md)). `createIssuer` signs
with its key's algorithm, so give the issuer a key the profile allows for
signing (`policy.check(profile, key.alg, "sign")`). The
[TanStack Start example](../../examples/tanstack-start-auth/README.md) switches
profile with `LATTICEGATE_PROFILE`.

## Rust

`latticegate-policy` is the engine behind the npm and CLI answers:

```rust
use latticegate_policy::{CivilDate, Decision, Role, builtin, compare};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = builtin("nist-default")?;
    let decision = profile.decide("ES256", Role::Verify, CivilDate::parse("2031-06-01")?)?;
    if let Decision::AllowedDeprecated { until, reason, basis } = &decision {
        println!("ES256 accepted until {until}: {reason}; see {}", basis[0].url);
    }

    // Moving from compat to pq-web: what would be rejected that is accepted today?
    let report = compare(&builtin("compat")?, &builtin("pq-web")?, CivilDate::parse("2026-12-05")?);
    for change in &report.newly_denied {
        println!("newly denied: {} for {}", change.algorithm, change.role);
    }
    println!("breaks anything: {}", report.breaks_anything());
    Ok(())
}
```

```toml
latticegate-policy = { git = "https://github.com/BetaBots-LLC/latticegate" }
```

## Command line

```console
$ latticegate policy list
cnsa2-strict        provisional          CNSA 2.0 algorithms only, as NSA's TLS 1.3 profile draft states them
cnsa2-transitional  provisional          Interim posture for national-security-system migrations (NSA advisory PP-26-4956)
nist-default        provisional          U.S. civilian federal direction: NIST IR 8547 and OMB M-26-15
eu-hybrid           experimental         Hybrid-first posture of BSI, ANSSI and the EU coordinated roadmap
pq-web              provisional          Post-quantum by default for ordinary web products
compat              provisional          First migration step: post-quantum alongside what you already run

Details: latticegate policy show <name>. Profiles are this project's reading of published guidance. Adopting one does not make a product compliant with, approved under, or certified against any of the documents it cites.
$ latticegate policy check ES256 --profile nist-default --date 2031-06-01
ES256 (quantum-vulnerable) under profile nist-default on 2031-06-01:
  verify:            DEPRECATED (accepted until 2035-12-31)
                     deprecated: tolerated during the transition, with a warning
  sign:              DEPRECATED (accepted until 2035-12-31)
                     deprecated: tolerated during the transition, with a warning
  schedule:          deprecated after 2030-12-31, disallowed after 2035-12-31
sources:
  [nist-ir-8547] NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 2026-10-27)
      https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
  [nist-statement-2026-12-03] NIST, Statement on Implications of Recent Research on Cryptographic Security (2026-12-03)
      https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security
  [rfc7518] RFC 7518, JSON Web Algorithms (JWA), §3.3–§3.5
      https://www.rfc-editor.org/rfc/rfc7518
  [rfc9864] RFC 9864, Fully-Specified Algorithms for JOSE and COSE (October 2025)
      https://www.rfc-editor.org/rfc/rfc9864
$ latticegate policy check ML-DSA-65 --profile cnsa2-strict
ML-DSA-65 (post-quantum) under profile cnsa2-strict on 2026-12-05:
  verify:            DENIED
                     not listed by this profile for this use
  sign:              DENIED
                     not listed by this profile for this use
  allowed by:        nist-default, eu-hybrid, pq-web, compat
sources:
  [nsa-cnsa2-tls-draft] draft-becker-cnsa2-tls-profile-06, CNSA Suite 2.0 Profile for TLS 1.3 (A. Becker, M. Jenkins, NSA; Independent Submission, 2026-10-30)
      https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html
```

`policy check` exits 0 for allowed and deprecated, 1 for denied; add
`--fail-on-deprecated` to fail a CI job on deprecated algorithms too.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| `"pqweb"` or `"nist"` | [`ERR_UNKNOWN_PROFILE`](../errors.md#err_unknown_profile) | Use a name from `policy.profiles`, or `{ toml }` for your own profile. |
| `"HS256"`, `"EdDSA"`, `"mldsa65"` | [`ERR_UNKNOWN_ALGORITHM`](../errors.md#err_unknown_algorithm) | Use registry names: `ML-DSA-65`, `Ed25519`, `ES256` … |
| A custom TOML profile is refused | [`ERR_PROFILE_INVALID`](../errors.md#err_profile_invalid) | The message names the rule; see [Writing a custom profile](../profiles.md#writing-a-custom-profile). |
| `date: "2031-13-01"` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | A real `YYYY-MM-DD` date or a `Date`. |
