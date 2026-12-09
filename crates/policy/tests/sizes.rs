//! Token size arithmetic, checked against independently built JSON and
//! base64url, and against the sizes measured with Node.js 26 / OpenSSL 3.5
//! in research report 06 (§2.2).
//!
//! Report 06 measured an OIDC-style JWT with header
//! `{"alg":…,"typ":"JWT","kid":"k-2026-12-04-01"}` and a 369-byte payload,
//! a DPoP proof with a 172-byte payload sent as `DPoP: <proof>`, and a JWK
//! Set of three keys with `kid`, `use` and `alg`. Reproducing those inputs
//! gives the report's numbers exactly, so there is no difference to explain;
//! the only caveat is that composite signatures with an ECDSA component are
//! computed at their maximum, because DER-encoded ECDSA varies in length.

#![allow(missing_docs)]

mod common;

use common::date;
use latticegate_policy::registry::lookup;
use latticegate_policy::size::{
    self, CheckSource, Severity, TokenSpec, Transport, base64url_len, check_token, dpop_proof_len,
    jwks_len, jwt_len,
};
use latticegate_policy::{CookiePolicy, builtin};

/// A minimal base64url (no padding) encoder, independent of the crate.
fn b64url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let index = (n >> (18 - 6 * i)) & 63;
            out.push(char::from(ALPHABET[usize::try_from(index).unwrap()]));
        }
    }
    out
}

const UUID: &str = "00000000-0000-0000-0000-000000000000";

fn report_06_payload() -> String {
    format!(
        r#"{{"iss":"https://login.example.com","sub":"248289761001","aud":"client-app-12345","exp":1796500000,"iat":1796496400,"nbf":1796496400,"jti":"{UUID}","scope":"openid profile email api:read api:write","sid":"{UUID}","email":"jane.doe@example.com","name":"Jane Doe","auth_time":1796496000,"azp":"client-app-12345"}}"#
    )
}

/// Builds a real compact JWS with a dummy signature of the right length.
fn independent_jwt(alg: &str, signature_bytes: usize) -> usize {
    let header = format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"k-2026-12-04-01"}}"#);
    let jwt = format!(
        "{}.{}.{}",
        b64url(header.as_bytes()),
        b64url(report_06_payload().as_bytes()),
        b64url(&vec![0u8; signature_bytes])
    );
    jwt.len()
}

const HEADER_EXTRA: &str = r#","typ":"JWT","kid":"k-2026-12-04-01""#;

#[test]
fn base64url_matches_independent_encoder() {
    for n in 0..300 {
        assert_eq!(base64url_len(n), b64url(&vec![0xA5; n]).len(), "n = {n}");
    }
}

#[test]
fn jwt_sizes_reproduce_report_06() {
    assert_eq!(report_06_payload().len(), 369);
    // (alg, signature bytes per FIPS 204 / RFC 7518, size measured in report 06)
    for (alg, sig, measured) in [
        ("ES256", 64, 648),
        ("Ed25519", 64, 651),
        ("ML-DSA-44", 2420, 3795),
        ("ML-DSA-65", 3309, 4980),
        ("ML-DSA-87", 4627, 6738),
    ] {
        let computed = jwt_len(lookup(alg).unwrap(), 369, HEADER_EXTRA.len(), 2048).unwrap();
        assert_eq!(
            computed,
            independent_jwt(alg, sig),
            "{alg}: independent JSON"
        );
        assert_eq!(computed, measured, "{alg}: report 06 measurement");
    }
    // RS256 with a 2048-bit key, as measured in the report.
    assert_eq!(
        jwt_len(lookup("RS256").unwrap(), 369, HEADER_EXTRA.len(), 2048).unwrap(),
        904
    );
    assert_eq!(independent_jwt("RS256", 256), 904);
}

#[test]
fn order_of_magnitude_against_es256() {
    let es256 = jwt_len(lookup("ES256").unwrap(), 369, HEADER_EXTRA.len(), 2048).unwrap();
    let mldsa87 = jwt_len(lookup("ML-DSA-87").unwrap(), 369, HEADER_EXTRA.len(), 2048).unwrap();
    assert!(mldsa87 > 10 * es256);
}

#[test]
fn dpop_and_jwks_reproduce_report_06() {
    let dpop_prefix = "DPoP: ".len();
    let jwks_extra = r#","kid":"k0","use":"sig""#.len();
    for (alg, dpop_header, jwks3) in [
        ("ES256", 544, 502),
        ("Ed25519", 484, 367),
        ("ML-DSA-44", 5909, 5452),
        ("ML-DSA-65", 8232, 8011),
        ("ML-DSA-87", 11127, 10570),
    ] {
        let a = lookup(alg).unwrap();
        assert_eq!(
            dpop_prefix + dpop_proof_len(a, size::DEFAULT_DPOP_PROOF_PAYLOAD_BYTES, 2048).unwrap(),
            dpop_header,
            "{alg} DPoP"
        );
        assert_eq!(
            jwks_len(a, 3, jwks_extra, 2048).unwrap(),
            jwks3,
            "{alg} JWKS"
        );
    }
    let proof_payload = format!(
        r#"{{"jti":"{UUID}","htm":"POST","htu":"https://api.example.com/v1/resource","iat":1796496400,"ath":"{}"}}"#,
        "A".repeat(43)
    );
    assert_eq!(proof_payload.len(), size::DEFAULT_DPOP_PROOF_PAYLOAD_BYTES);
}

#[test]
fn non_jose_algorithms_have_no_token_size() {
    assert!(jwt_len(lookup("ML-KEM-768").unwrap(), 100, 0, 2048).is_err());
    assert!(jwt_len(lookup("HashML-DSA-65").unwrap(), 100, 0, 2048).is_err());
}

#[test]
fn composite_sizes_are_upper_bounds() {
    let c = lookup("ML-DSA-65-ES256").unwrap();
    let pure = jwt_len(lookup("ML-DSA-65").unwrap(), 369, 0, 2048).unwrap();
    let composite = jwt_len(c, 369, 0, 2048).unwrap();
    assert!(composite > pure && composite < pure + 110);
}

fn spec(transport: Transport) -> TokenSpec {
    TokenSpec::new(369, transport).with_header_extra_bytes(HEADER_EXTRA.len())
}

#[test]
fn ml_dsa_tokens_do_not_fit_in_cookies() {
    let cookie = Transport::Cookie {
        name_bytes: "session".len(),
        attribute_bytes: "; Path=/; Secure; HttpOnly; SameSite=Lax".len(),
    };
    let profile = builtin("compat").unwrap();
    assert_eq!(
        profile.tokens().cookie.value,
        CookiePolicy::SignedTokenAllowed
    );
    let report = check_token(&profile, &spec(cookie), date("2026-12-04")).unwrap();
    let finding = report
        .findings()
        .into_iter()
        .find(|c| matches!(&c.source, CheckSource::Limit(l) if l.id == "cookie-rfc6265"))
        .expect("RFC 6265 finding");
    assert_eq!(finding.algorithm.name, "ML-DSA-65");
    assert_eq!(finding.measured_bytes, "session".len() + 1 + 4980 + 40);
    assert_eq!(finding.excess_bytes(), finding.measured_bytes - 4096);
    assert_eq!(
        finding.url(),
        Some("https://www.rfc-editor.org/rfc/rfc6265#section-6.1")
    );

    // pq-web forbids signed tokens in cookies outright.
    let report = check_token(
        &builtin("pq-web").unwrap(),
        &spec(cookie),
        date("2026-12-04"),
    )
    .unwrap();
    assert!(report.findings().iter().any(|c| matches!(
        &c.source,
        CheckSource::Profile { rule: "tokens.cookie", basis } if !basis.is_empty()
    )));
}

#[test]
fn bearer_tokens_fit_default_header_limits_but_not_hpack() {
    for name in ["cnsa2-strict", "nist-default", "pq-web"] {
        let report = check_token(
            &builtin(name).unwrap(),
            &spec(Transport::Bearer),
            date("2026-12-04"),
        )
        .unwrap();
        let errors: Vec<_> = report
            .findings()
            .into_iter()
            .filter(|c| c.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{name}: {errors:?}");
        let hpack = report
            .checks
            .iter()
            .find(|c| matches!(&c.source, CheckSource::Limit(l) if l.id == "http2-hpack-table"))
            .unwrap();
        assert!(
            hpack.exceeded,
            "{name}: ML-DSA-65/87 bearer tokens cannot be HPACK-indexed"
        );
        assert_eq!(hpack.severity, Severity::Info);
    }
}

#[test]
fn ml_dsa_dpop_exceeds_nginx_and_apache() {
    let report = check_token(
        &builtin("nist-default").unwrap(),
        &spec(Transport::Dpop),
        date("2026-12-04"),
    )
    .unwrap();
    let worst = report.worst().unwrap();
    assert_eq!(worst.algorithm.name, "ML-DSA-87");
    assert_eq!(worst.proof_bytes, Some(11127 - "DPoP: ".len()));
    let ids: Vec<&str> = report
        .findings()
        .iter()
        .filter_map(|c| match &c.source {
            CheckSource::Limit(l) => Some(l.id.as_str()),
            CheckSource::Profile { .. } => None,
        })
        .collect();
    for expected in [
        "nginx-header-buffer",
        "apache-field-size",
        "nodejs-max-header-size",
        "haproxy-header-block",
        "aws-apigw-http-api",
    ] {
        assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
    }
    for within in [
        "envoy-max-request-headers",
        "aws-alb-request-headers",
        "cloudflare-request-headers",
        "aws-cloudfront-request",
    ] {
        assert!(!ids.contains(&within), "{within} should not be exceeded");
    }
    // nginx: one header line "DPoP: <proof>\r\n" = 4 + 2 + 11121 + 2.
    let nginx = report
        .checks
        .iter()
        .find(|c| matches!(&c.source, CheckSource::Limit(l) if l.id == "nginx-header-buffer"))
        .unwrap();
    assert_eq!(nginx.measured_bytes, 4 + 2 + (11127 - 6) + 2);
    assert_eq!(nginx.excess_bytes(), nginx.measured_bytes - 8192);
}

#[test]
fn other_request_bytes_count_toward_totals() {
    let profile = builtin("pq-web").unwrap();
    let base = check_token(&profile, &spec(Transport::Bearer), date("2026-12-04")).unwrap();
    let busy = check_token(
        &profile,
        &spec(Transport::Bearer).with_other_request_bytes(200, 6000),
        date("2026-12-04"),
    )
    .unwrap();
    let find = |r: &latticegate_policy::TokenReport, id: &str| {
        r.checks
            .iter()
            .find(|c| matches!(&c.source, CheckSource::Limit(l) if l.id == id))
            .unwrap()
            .clone()
    };
    assert!(!find(&base, "aws-apigw-http-api").exceeded);
    let api = find(&busy, "aws-apigw-http-api");
    assert!(api.exceeded);
    assert_eq!(
        api.measured_bytes,
        find(&base, "aws-apigw-http-api").measured_bytes + 6200
    );
}

#[test]
fn rsa_modulus_assumption_is_used() {
    let profile = builtin("compat").unwrap();
    let spec_2048 = TokenSpec::new(10, Transport::Bearer).with_rsa_modulus_bits(2048);
    let spec_8192 = TokenSpec::new(10, Transport::Bearer).with_rsa_modulus_bits(8192);
    let size_of = |spec: &TokenSpec| {
        check_token(&profile, spec, date("2026-12-04"))
            .unwrap()
            .sizes
            .iter()
            .find(|s| s.algorithm.name == "RS256")
            .unwrap()
            .token_bytes
    };
    assert_eq!(
        size_of(&spec_8192) - size_of(&spec_2048),
        base64url_len(1024) - base64url_len(256)
    );
}

#[test]
fn profile_max_token_size_is_checked() {
    let profile = builtin("cnsa2-strict").unwrap();
    let report = check_token(
        &profile,
        &TokenSpec::new(2000, Transport::Bearer),
        date("2026-12-04"),
    )
    .unwrap();
    let rule = report
        .checks
        .iter()
        .find(|c| {
            matches!(
                &c.source,
                CheckSource::Profile {
                    rule: "tokens.max_token_bytes",
                    ..
                }
            )
        })
        .unwrap();
    assert!(rule.exceeded, "{rule:?}");
    assert_eq!(rule.limit_bytes, Some(8000));
}

#[test]
fn limits_table_rows_cite_vendor_documentation() {
    let limits = size::limits().unwrap();
    for id in [
        "cookie-rfc6265",
        "nginx-header-buffer",
        "apache-field-size",
        "nodejs-max-header-size",
        "haproxy-header-block",
        "envoy-max-request-headers",
        "aws-alb-single-header",
        "aws-alb-request-headers",
        "aws-apigw-http-api",
        "aws-apigw-rest",
        "aws-apigw-rest-private",
        "aws-cloudfront-request",
        "cloudflare-request-headers",
        "http2-hpack-table",
    ] {
        let row = limits
            .iter()
            .find(|l| l.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(row.url.starts_with("https://"));
        assert!(!row.quote.is_empty());
        assert_eq!(row.confirmed, date("2026-12-04"));
    }
}

/// `jwk_len` computes lengths without building the JSON; check it against
/// JSON built independently for every JOSE algorithm and RSA size.
#[test]
fn jwk_lengths_match_independently_built_json() {
    use latticegate_policy::registry::{JwkShape, all};
    use latticegate_policy::size::jwk_len;
    for algorithm in all().iter().filter(|a| a.jwk.is_some()) {
        for bits in [2048, 3072, 4096] {
            let b64 = |n: usize| b64url(&vec![0xA5; n]);
            for include_alg in [false, true] {
                let alg = if include_alg || algorithm.jwk == Some(JwkShape::Akp) {
                    format!(r#","alg":"{}""#, algorithm.name)
                } else {
                    String::new()
                };
                let json = match algorithm.jwk.unwrap() {
                    JwkShape::Akp => format!(
                        r#"{{"kty":"AKP"{alg},"pub":"{}"}}"#,
                        b64(algorithm.public_key.max_bytes(bits))
                    ),
                    JwkShape::Ec {
                        crv,
                        coordinate_bytes,
                    } => format!(
                        r#"{{"kty":"EC","crv":"{crv}","x":"{}","y":"{}"{alg}}}"#,
                        b64(coordinate_bytes),
                        b64(coordinate_bytes)
                    ),
                    JwkShape::Okp { crv, x_bytes } => {
                        format!(
                            r#"{{"kty":"OKP","crv":"{crv}","x":"{}"{alg}}}"#,
                            b64(x_bytes)
                        )
                    }
                    JwkShape::Rsa => format!(
                        r#"{{"kty":"RSA","n":"{}","e":"AQAB"{alg}}}"#,
                        b64(algorithm.public_key.max_bytes(bits))
                    ),
                };
                assert_eq!(
                    jwk_len(algorithm, include_alg, bits).unwrap(),
                    json.len(),
                    "{} {bits} {include_alg}",
                    algorithm.name
                );
            }
        }
    }
}

/// Sizes are caller input (a `doctor --payload-bytes` flag). The arithmetic
/// saturates instead of overflowing, so a huge input can never wrap around
/// to a small size, in debug or release builds; `check_token` rejects it.
#[test]
fn huge_inputs_saturate_and_are_rejected() {
    use latticegate_policy::size::{SizeError, compact_jws_len};
    let n = 3usize << 62;
    assert!(base64url_len(n) >= n);
    assert_eq!(base64url_len(usize::MAX), usize::MAX);
    assert_eq!(compact_jws_len(usize::MAX, 1, 1), usize::MAX);
    let ml_dsa = lookup("ML-DSA-65").unwrap();
    assert_eq!(jwt_len(ml_dsa, n, 0, 4096).unwrap(), usize::MAX);
    assert_eq!(jwks_len(ml_dsa, usize::MAX, 0, 4096).unwrap(), usize::MAX);
    let profile = builtin("pq-web").unwrap();
    let today = date("2026-12-04");
    for spec in [
        TokenSpec::new(n, Transport::Bearer),
        TokenSpec::new(369, Transport::Bearer).with_header_extra_bytes(usize::MAX),
        TokenSpec::new(369, Transport::Bearer).with_other_request_bytes(usize::MAX, 0),
        TokenSpec::new(369, Transport::Dpop).with_dpop_proof_payload_bytes(n),
        TokenSpec::new(
            369,
            Transport::Cookie {
                name_bytes: 2,
                attribute_bytes: usize::MAX,
            },
        ),
    ] {
        assert_eq!(
            check_token(&profile, &spec, today).unwrap_err(),
            SizeError::TooLarge,
            "{spec:?}"
        );
    }
}

/// A DPoP proof is a JWT too, and the profile's maximum token size bounds
/// it. nist-default's ML-DSA-87 proof is about 11 KB while its access token
/// is about 6.7 KB.
#[test]
fn dpop_proof_is_held_to_the_profile_token_limit() {
    let profile = builtin("nist-default").unwrap();
    let report = check_token(&profile, &spec(Transport::Dpop), date("2026-12-04")).unwrap();
    let largest_proof = report
        .sizes
        .iter()
        .filter_map(|s| s.proof_bytes)
        .max()
        .unwrap();
    assert!(largest_proof > 8000);
    let rule = report
        .checks
        .iter()
        .find(|c| {
            matches!(
                c.source,
                CheckSource::Profile {
                    rule: "tokens.max_token_bytes",
                    ..
                }
            )
        })
        .unwrap();
    assert!(rule.exceeded, "{rule:?}");
    assert_eq!(rule.measured_bytes, largest_proof);
    assert_eq!(rule.algorithm.name, "ML-DSA-87");
    assert!(
        rule.explanation.contains("DPoP proof"),
        "{}",
        rule.explanation
    );
    // Without DPoP the same rule measures the access token.
    let bearer = check_token(&profile, &spec(Transport::Bearer), date("2026-12-04")).unwrap();
    let rule = bearer
        .checks
        .iter()
        .find(|c| {
            matches!(
                c.source,
                CheckSource::Profile {
                    rule: "tokens.max_token_bytes",
                    ..
                }
            )
        })
        .unwrap();
    assert_eq!(rule.measured_bytes, bearer.worst().unwrap().token_bytes);
    assert!(!rule.exceeded);
}

/// The RSA modulus sets the worst case, so it must be one the profile
/// accepts: below the minimum would understate it.
#[test]
fn rsa_modulus_outside_the_accepted_range_is_rejected() {
    use latticegate_policy::size::{MAX_RSA_MODULUS_BITS, SizeError};
    let today = date("2026-12-04");
    for (name, min) in [
        ("compat", 2048),
        ("cnsa2-transitional", 3072),
        ("eu-hybrid", 3000),
    ] {
        let profile = builtin(name).unwrap();
        for bits in [0, min - 1, MAX_RSA_MODULUS_BITS + 1] {
            let spec = TokenSpec::new(369, Transport::Bearer).with_rsa_modulus_bits(bits);
            assert_eq!(
                check_token(&profile, &spec, today).unwrap_err(),
                SizeError::RsaModulus {
                    bits,
                    min,
                    max: MAX_RSA_MODULUS_BITS
                },
                "{name} {bits}"
            );
        }
        for bits in [min, MAX_RSA_MODULUS_BITS] {
            let spec = TokenSpec::new(369, Transport::Bearer).with_rsa_modulus_bits(bits);
            check_token(&profile, &spec, today).unwrap();
        }
    }
    // Profiles without RSA still apply RFC 7518's floor to the input.
    let spec = TokenSpec::new(369, Transport::Bearer).with_rsa_modulus_bits(1024);
    assert!(matches!(
        check_token(&builtin("pq-web").unwrap(), &spec, today),
        Err(SizeError::RsaModulus { min: 2048, .. })
    ));
}

/// SLH-DSA is never a token algorithm: the token budget of every profile
/// leaves it out, whatever the profile permits for detached signatures, and
/// `check_detached` puts its signature against the same limits instead.
#[test]
fn slh_dsa_is_detached_only_and_would_not_fit_as_a_token() {
    for name in latticegate_policy::BUILTIN_NAMES {
        let report = check_token(
            &builtin(name).unwrap(),
            &spec(Transport::Bearer),
            date("2026-12-04"),
        )
        .unwrap();
        assert!(
            report
                .sizes
                .iter()
                .all(|s| !s.algorithm.name.starts_with("SLH-DSA")),
            "{name}"
        );
    }
    let small = lookup("SLH-DSA-SHAKE-128s").unwrap();
    let report = size::check_detached(small, &spec(Transport::Bearer)).unwrap();
    assert_eq!(report.signature_bytes, 7_856);
    assert_eq!(report.public_key_bytes, 32);
    // A compact JWS with a 7,856-byte signature: over 10 KB of base64url.
    assert!(report.as_token.token_bytes > base64url_len(7_856));
    let exceeded: Vec<String> = report
        .findings()
        .iter()
        .filter_map(|c| match &c.source {
            CheckSource::Limit(limit) => Some(limit.id.to_string()),
            CheckSource::Profile { .. } => None,
        })
        .collect();
    assert!(
        !exceeded.is_empty(),
        "the smallest set already exceeds limits"
    );
    // The largest set exceeds strictly more of them.
    let large = lookup("SLH-DSA-SHAKE-256f").unwrap();
    let large_report = size::check_detached(large, &spec(Transport::Bearer)).unwrap();
    assert!(large_report.findings().len() >= report.findings().len());
    assert_eq!(large_report.signature_bytes, 49_856);
    // Not for token algorithms, and not for DPoP (which embeds a JWK).
    assert!(size::check_detached(lookup("ML-DSA-65").unwrap(), &spec(Transport::Bearer)).is_err());
    assert!(size::check_detached(small, &spec(Transport::Dpop)).is_err());
}
