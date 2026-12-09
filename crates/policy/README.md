# latticegate-policy

Named, versioned, machine-checkable post-quantum migration **profiles**, an
algorithm registry, a dated decision engine and token size budgets. No
cryptography.

- `registry`: every algorithm identifier the toolkit may meet (JOSE, TLS 1.3
  groups, application-layer KEMs, HashML-DSA, and the six SLH-DSA-SHAKE
  parameter sets of FIPS 205, which are for detached signatures only), with
  sizes from the standards.
  Unknown names are an error that suggests the closest registered name
  (`registry::suggest`: `mldsa65` → `ML-DSA-65`, `RS257` → `RS256`; nothing
  for `HS256` or `Dilithium3`), the suggestion the command-line tool shows
  too.
- `profile`: six built-in profiles (`cnsa2-strict`, `cnsa2-transitional`,
  `nist-default`, `eu-hybrid`, `pq-web`, `compat`) as TOML data in
  [`profiles/`](profiles), with a citation for every rule, and validation for
  custom ones. Each profile says in `[[signatures.detached]]` what it
  permits for SLH-DSA (files, releases, firmware, documents; never tokens):
  `nist-default`, `pq-web` and `compat` permit the six SHAKE sets,
  `eu-hybrid` the 192 and 256 sets (BSI TR-02102-1 recommends only
  categories 3 and 5), and the two CNSA 2.0 profiles none (the CNSA 2.0 FAQ:
  SLH-DSA "is not approved for any use in NSS"). An SLH-DSA set no group
  names is denied.
- `engine`: may this algorithm verify, sign or establish keys on this date?
  `Allowed`, `AllowedDeprecated { until, .. }` or `Denied { reason, .. }`,
  each with the sources behind the rule; and `compare` for migration planning.
- `size`: exact JWT sizes, DPoP and JWK Set estimates, and checks against the
  documented limits of browsers, nginx, Apache, Node.js, HAProxy, Envoy, AWS,
  Cloudflare and HTTP/2 ([`data/limits.toml`](data/limits.toml)). SLH-DSA is
  never in a token budget; `check_detached` shows what its signature would
  cost against the same limits, which is why it signs no tokens.

The profiles are this project's reading of published guidance. Adopting one
does not make a product compliant with, approved under, or certified against
any of the documents it cites. See [docs/profiles.md](https://latticegate.dev/docs/reference/profiles).
