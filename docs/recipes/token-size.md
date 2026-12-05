# Check whether tokens fit

**Use it when** you switch tokens to ML-DSA, before you deploy. Post-quantum
signatures break deployments by size before anything else: an ML-DSA-65 JWT
is about 4.7 KB, an ML-DSA-87 JWT about 6.5 KB, while browsers only have to
store 4,096 bytes per cookie and several proxies cap a header line at 8 KB.
`policy.tokenBudget` (and `latticegate doctor`) compute the worst case over
every algorithm a profile accepts and check it against the documented limits
of browsers, nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS, Cloudflare
and HTTP/2, each with its source.

| Algorithm | Typical JWT (OIDC claims) | Fits a 4,096-byte cookie |
| --- | ---: | --- |
| ES256 (classical) | 657 B | yes |
| ML-DSA-44 | 3,803 B | yes, barely |
| ML-DSA-65 | 4,988 B | **no** |
| ML-DSA-87 | 6,746 B | **no** |

(From the [`latticegate-jose` README](../../crates/jose/README.md#token-sizes),
for a 347-byte claims set.)

## TypeScript

```ts
import { jwk, jwt, policy } from "latticegate";

// Describe the token you will issue: your real claims, measured as JSON.
const claims = { iss: "https://id.example.com", sub: "user-123", aud: "orders-api", scope: "orders:read" };

// As a cookie: does not fit, and pq-web allows only an opaque session reference in cookies.
const asCookie = await policy.tokenBudget("pq-web", { claims, transport: "cookie" });
console.log("cookie fits:", asCookie.fits);
for (const finding of asCookie.findings) console.log(` - ${finding.component}: ${finding.explanation}`);

// As a bearer token, with the other headers your clients send (cookies, user agent, tracing).
const asBearer = await policy.tokenBudget("pq-web", { claims, transport: "bearer", otherHeaderBytes: 1500 });
console.log("bearer fits:", asBearer.fits, "worst case:", asBearer.worst);

// The numbers are exact for tokens made by jwt.sign:
const token = await jwt.sign(claims, await jwk.generate("ML-DSA-65"));
console.log("real token:", token.length, "bytes");

// In a test, fail the build when a change to the claims or the profile breaks a limit.
if (!asBearer.fits) throw new Error(asBearer.findings.map((finding) => finding.explanation).join("\n"));
```

`tokenBudget(profile, { claims | payloadBytes, transport?, otherHeaderBytes?,
requestLineBytes?, kid?, typ?, cookieName?, cookieAttributes? }, { date? })`
returns `fits` (no limit of severity `error` exceeded), `worst`, the `sizes`
per algorithm, the exceeded limits in `findings` and every limit in
`checks`. A limit of severity `info` (the HTTP/2 header table) only costs
speed.

If tokens do not fit:

1. Keep them out of cookies: [Keep the token on the server](server-side-session.md).
2. Keep claims small; put large data (permissions lists, profiles) behind
   an API, not in the token.
3. Raise the server limits that `findings` names (nginx
   `large_client_header_buffers`, Apache `LimitRequestFieldSize`).
4. ML-DSA-44 is smaller, if your profile allows it
   (`policy.check(profile, "ML-DSA-44", "sign")`).

## Rust

```rust
use latticegate_jose::{Algorithm, Claims, SigningKey};
use latticegate_policy::{CivilDate, TokenSpec, Transport, builtin, check_token};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The exact length of one token before issuing it.
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let claims = Claims::new("https://id.example.com", "user-123", "orders-api");
    let length = key.jwt_len(&claims)?;
    assert_eq!(length, key.sign_jwt(&claims)?.len());

    // The worst case under a profile, as a cookie, against every documented limit.
    let payload_bytes = serde_json::to_vec(&claims)?.len();
    let header_extra = r#","kid":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx","typ":"JWT""#.len();
    let cookie = Transport::Cookie { name_bytes: "session".len(), attribute_bytes: "; Path=/; Secure; HttpOnly; SameSite=Lax".len() };
    let spec = TokenSpec::new(payload_bytes, cookie).with_header_extra_bytes(header_extra);
    let report = check_token(&builtin("pq-web")?, &spec, CivilDate::parse("2026-12-05")?)?;
    for check in report.findings() {
        println!("{}: {}", check.component, check.explanation);
    }
    println!("this token: {length} bytes");
    Ok(())
}
```

## Command line

`doctor` prints the same check, with sources, and exits 1 when a limit that
rejects requests is exceeded, so it can gate CI:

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
  ok        Apache httpd 2.4 (LimitRequestFieldSize 8190)                          4679 <= 8190 bytes
  ok        Node.js http server (--max-http-header-size, 16 KiB)                   4679 <= 16384 bytes
  ok        HAProxy (tune.bufsize 16384 minus tune.maxrewrite 1024)                4679 <= 15360 bytes
  ok        Envoy (max_request_headers_kb, 60 KiB)                                 4679 <= 61440 bytes
  ok        AWS Application Load Balancer (single header, 16 K)                    4679 <= 16000 bytes
  ok        AWS Application Load Balancer (entire request header, 64 K)            4679 <= 64000 bytes
  ok        AWS API Gateway HTTP API (request line and headers, 10,240 bytes)      4679 <= 10240 bytes
  ok        AWS API Gateway REST API (all headers, 20,480 bytes)                   4679 <= 20480 bytes
  ok        AWS API Gateway private REST API (all headers, 8,000 bytes)            4679 <= 8000 bytes
  ok        Amazon CloudFront (request including headers, 32,768 bytes)            4679 <= 32768 bytes
  ok        Cloudflare (request headers, 128 KB total)                             4679 <= 128000 bytes
  note      HTTP/2 HPACK dynamic table (SETTINGS_HEADER_TABLE_SIZE default 4,096)  4707 > 4096 bytes
            4707 bytes with ML-DSA-65 exceeds 4096 by 611 bytes: The header cannot be indexed, so the full token is sent again on every request on the connection; adding it also empties the table.
            source: RFC 9113 §6.5.2 (initial table size) and RFC 7541 §4.1, §4.4 (entry size, eviction) <https://www.rfc-editor.org/rfc/rfc7541#section-4.1>
  ok        profile pq-web: maximum token size                                     4661 <= 8000 bytes
  EXCEEDED  profile pq-web: what a cookie may carry
            this profile allows only an opaque session reference in cookies; keep the signed token server-side
            source: NIST IR 8587, Protecting Tokens and Assertions from Forgery, Theft, and Misuse (final, September 2026), §7.7; RFC 6265, HTTP State Management Mechanism, §6.1; NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 2026-10-27) <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8587.pdf>

Result: DOES NOT FIT. 2 limit(s) exceeded. Keep large tokens out of cookies (use an opaque session reference), raise the server limits shown, or use a smaller parameter set.
1 informational limit(s) exceeded (slower, not rejected).
```

As a bearer token the same claims fit every limit in the table
(`latticegate doctor --claims claims.json` ends with `Result: fits.` and
exits 0). In CI:

```yaml
- name: Post-quantum tokens fit our proxies
  run: latticegate doctor --profile pq-web --claims config/typical-claims.json --other-headers-bytes 1500
```

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Sign-in works but the next request is anonymous | none: the browser dropped the oversized cookie silently | Keep the token on the server; check with `transport: "cookie"`. |
| Requests fail with 431 or 400 at a proxy | none at latticegate (the proxy refuses the header) | Raise the limit named in `findings`, or move the token out of headers that carry other large values. |
| `payloadBytes: -1` or a huge value | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument), [`ERR_TOKEN_BUDGET`](../errors.md#err_token_budget) | Pass realistic byte counts, or `claims`. |
| A truncated token reaches the verifier | [`ERR_JWT_MALFORMED`](../errors.md#err_jwt_malformed) | Something cut the token (usually a cookie); see above. |
