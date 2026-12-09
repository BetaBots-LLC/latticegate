//! `latticegate jwt sign`, `jwt verify` and `jwt inspect`.

use std::fmt::Write as _;

use latticegate_jose::jws::Header;
use latticegate_jose::{
    Algorithm, Claims, DEFAULT_LIFETIME_SECS, ErrorKind, FixedClock, Issuer, MigrationPhase,
    Verifier,
};
use latticegate_policy::{CivilDate, Role};
use serde_json::{Map, Value, json};

use crate::cli::{JwtInspectArgs, JwtSignArgs, JwtVerifyArgs};
use crate::cmd::profile;
use crate::encoding::base64url_decode;
use crate::error::CliError;
use crate::files::{self, Location, MAX_SMALL_FILE, Mode, WriteOptions};
use crate::keys::{self, Alg, KeyFile, PrivateKey, PublicKey};
use crate::output::Report;
use crate::time::{format_unix, now};

/// The browser cookie floor of RFC 6265, Section 6.1.
const COOKIE_LIMIT: usize = 4096;

/// Reads a claims file: a JSON object without duplicate member names.
pub(crate) fn read_claims(location: &Location) -> Result<Map<String, Value>, CliError> {
    let bytes = files::read_public("claims", location, MAX_SMALL_FILE)?;
    crate::json::parse_object(&bytes).map_err(|why| {
        CliError::input(
            "invalid-claims",
            format!("the claims in {} are not usable: {why}", location.describe("standard input")),
        )
        .hint(r#"write the claims as one JSON object, for example {"iss":"https://id.example.com","sub":"user-123","aud":"orders-api"}"#)
    })
}

/// The claims `jwt sign` signs: the file's claims, with `iat` and `exp`
/// added when `exp` is missing (or replaced with `--expires-in`).
/// Returns the claims and the names of the claims that were added.
pub(crate) fn prepare_claims(
    map: Map<String, Value>,
    expires_in: Option<i64>,
    now: i64,
) -> Result<(Claims, Vec<&'static str>), CliError> {
    let mut claims: Claims = serde_json::from_value(Value::Object(map)).map_err(|e| {
        CliError::input(
            "invalid-claims",
            format!("a registered claim has the wrong type: {e}"),
        )
        .hint(
            "iss, sub and jti are strings; aud is a string or an array of strings; exp, nbf and \
             iat are integers (seconds since 1970-01-01T00:00:00Z)",
        )
    })?;
    let mut added = Vec::new();
    let lifetime = match (expires_in, claims.exp) {
        (Some(seconds), _) => Some(seconds),
        (None, None) => Some(DEFAULT_LIFETIME_SECS),
        (None, Some(_)) => None,
    };
    if let Some(lifetime) = lifetime {
        let issued = match claims.iat {
            Some(iat) => iat,
            None => {
                claims.iat = Some(now);
                added.push("iat");
                now
            }
        };
        if claims.exp.is_none() {
            added.push("exp");
        }
        claims.exp = Some(issued.saturating_add(lifetime));
    }
    Ok((claims, added))
}

/// The JOSE algorithm for a name given on the command line.
fn jose_algorithm(name: &str) -> Result<Algorithm, CliError> {
    Algorithm::from_name(name).ok_or_else(|| {
        let hint = if name.eq_ignore_ascii_case("none")
            || name.to_ascii_uppercase().starts_with("HS")
        {
            "unsigned tokens and shared-secret (HMAC) algorithms are never accepted here".to_owned()
        } else if name.to_ascii_uppercase().starts_with("SLH-DSA") {
            format!("{}; {}", keys::NO_JOSE_FOR_SLH_DSA, keys::SLH_DSA_INSTEAD)
        } else {
            "JWS names are case-sensitive: ML-DSA-44, ML-DSA-65, ML-DSA-87, and, for migration, \
             ES256, Ed25519, EdDSA, RS256, PS256"
                .to_owned()
        };
        CliError::usage(format!(
            "--alg {name:?} is not a JWS algorithm latticegate knows"
        ))
        .hint(hint)
    })
}

fn signing_key(
    args: &JwtSignArgs,
) -> Result<(latticegate_jose::SigningKey, Vec<String>), CliError> {
    let location = Location::parse(&args.key);
    let alg = args.alg.as_deref().map(Alg::parse).transpose()?;
    let loaded = keys::load("signing key", &location, alg)?;
    let warnings = loaded.warnings.clone();
    let key = match keys::expect_private(loaded, &location, "signing a token")? {
        PrivateKey::Sig(key) => key,
        PrivateKey::Kem(k) => {
            return Err(CliError::input(
                "wrong-key-kind",
                format!(
                    "{} is an {} key, which cannot sign",
                    location.describe("standard input"),
                    k.algorithm()
                ),
            )
            .hint("make a signing key with: latticegate keygen --out issuer.jwk"));
        }
    };
    let jose_key = keys::to_jose_signing(&key)?;
    let jose_key = match &args.kid {
        Some(kid) => jose_key.with_kid(kid.clone()),
        None => jose_key,
    };
    Ok((jose_key, warnings))
}

pub(crate) fn sign(args: &JwtSignArgs, json_mode: bool) -> Result<Report, CliError> {
    let key_location = Location::parse(&args.key);
    let claims_location = Location::parse(&args.claims);
    let out = args.out.as_ref().map(Location::parse);
    if let Some(out) = &out {
        files::refuse_json_stdout(json_mode, out, "token", "token")?;
    }
    if key_location == Location::Std && claims_location == Location::Std {
        return Err(CliError::usage(
            "the key and the claims cannot both come from standard input",
        ));
    }
    let (key, mut warnings) = signing_key(args)?;
    let algorithm = key.algorithm();
    if let Some(name) = &args.profile {
        let profile = profile(name)?;
        let today = CivilDate::today_utc();
        let decision = profile
            .decide(algorithm.name(), Role::Sign, today)
            .map_err(|e| CliError::usage(e.to_string()))?;
        if decision.is_denied() {
            return Err(CliError::negative(
                "policy-denied",
                format!(
                    "profile {} does not allow signing with {algorithm} on {today}: {decision}",
                    profile.name()
                ),
            )
            .hint(format!(
                "use a key of an algorithm the profile allows (`latticegate keygen --profile {}`)",
                profile.name()
            )));
        }
    }
    let now = now();
    let (claims, added) = prepare_claims(read_claims(&claims_location)?, args.expires_in, now)?;
    if claims.iss.is_none() {
        warnings.push("the claims have no \"iss\"; verifiers (including `jwt verify`) need it to choose the key".to_owned());
    }
    if claims.aud.is_none() {
        warnings.push(
            "the claims have no \"aud\": any API that trusts this issuer would accept the token \
             (RFC 8725, Section 3.9)"
                .to_owned(),
        );
    }
    if let Some(exp) = claims.exp {
        if exp <= now {
            warnings.push(format!(
                "the token is already expired (exp {})",
                format_unix(exp)
            ));
        }
    }
    let mut header = Header::jwt();
    if let Some(typ) = &args.typ {
        header = header.with_type(typ.clone());
    }
    let token = key
        .sign_jwt_with_header(&header, &claims)
        .map_err(|e| match e.kind() {
            ErrorKind::Random => CliError::system("random-source", e.to_string()),
            _ => CliError::input("invalid-claims", e.to_string()),
        })?;
    if token.len() > COOKIE_LIMIT {
        warnings.push(format!(
            "this token is {} bytes, more than the {COOKIE_LIMIT} bytes browsers must support per \
             cookie (RFC 6265, Section 6.1); keep it out of cookies, and run `latticegate doctor` \
             for the full check",
            token.len()
        ));
    }
    let human = match &out {
        Some(out) => {
            let mut data = token.clone();
            data.push('\n');
            files::write_output(
                "token",
                out,
                data.as_bytes(),
                Mode::Secret,
                WriteOptions {
                    force: args.force,
                    force_terminal: true,
                },
            )?;
            format!(
                "Issued a {}-byte {algorithm} token, written to {}. Key ID: {}.",
                token.len(),
                match out {
                    Location::Std => "standard output".to_owned(),
                    Location::Path(path) => {
                        format!("{} ({})", path.display(), files::SECRET_FILE_NOTE)
                    }
                },
                key.kid()
            )
        }
        None => token.clone(),
    };
    let parts = decode_parts(&token).ok();
    let json = json!({
        "token": token,
        "algorithm": algorithm.name(),
        "kid": key.kid(),
        "token_bytes": token.len(),
        "header": parts.as_ref().map(|p| p.header.clone()),
        "claims": serde_json::to_value(&claims).unwrap_or(Value::Null),
        "added_claims": added,
        "token_file": args.out.as_ref().map(|o| Location::parse(o).describe("-")),
    });
    let mut report = Report::new(human, json).warnings(warnings);
    // With --out -, the token is the data on standard output.
    report.human_to_stderr = out == Some(Location::Std);
    Ok(report)
}

/// A token split and decoded, without any verification.
#[derive(Debug)]
pub(crate) struct Parts {
    header: Value,
    /// The payload as JSON, if it is JSON.
    payload: Option<Value>,
    payload_bytes: usize,
    signature_bytes: usize,
    duplicate_note: Option<String>,
}

pub(crate) fn decode_parts(token: &str) -> Result<Parts, CliError> {
    let malformed = |message: String| {
        CliError::input("malformed-token", message)
            .hint("a JWT is three base64url parts separated by dots: header.payload.signature")
    };
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() == 5 {
        return Err(CliError::input(
            "encrypted-token",
            "this is a JWE (an encrypted token, five parts); latticegate handles signed tokens only",
        ));
    }
    let [header, payload, signature] = parts.as_slice() else {
        return Err(malformed(format!(
            "not a compact JWS: expected 3 dot-separated parts, found {}",
            parts.len()
        )));
    };
    let header_bytes = base64url_decode(header)
        .ok_or_else(|| malformed("the header is not base64url without padding".to_owned()))?;
    let payload_bytes = base64url_decode(payload)
        .ok_or_else(|| malformed("the payload is not base64url without padding".to_owned()))?;
    let signature_bytes = base64url_decode(signature)
        .ok_or_else(|| malformed("the signature is not base64url without padding".to_owned()))?;
    let mut duplicate_note = None;
    let header = match crate::json::parse_object(&header_bytes) {
        Ok(map) => Value::Object(map),
        Err(why) => match serde_json::from_slice::<Map<String, Value>>(&header_bytes) {
            Ok(map) => {
                duplicate_note = Some(format!("header: {why}; verifiers reject this token"));
                Value::Object(map)
            }
            Err(_) => return Err(malformed(format!("the header is not a JSON object: {why}"))),
        },
    };
    let payload = match crate::json::parse(&payload_bytes) {
        Ok(value) => Some(value),
        Err(why) => match serde_json::from_slice::<Value>(&payload_bytes) {
            Ok(value) => {
                duplicate_note = Some(format!("claims: {why}; verifiers reject this token"));
                Some(value)
            }
            Err(_) => None,
        },
    };
    Ok(Parts {
        header,
        payload,
        payload_bytes: payload_bytes.len(),
        signature_bytes: signature_bytes.len(),
        duplicate_note,
    })
}

fn read_token(location: &Location) -> Result<String, CliError> {
    let bytes = files::read_public("token", location, MAX_SMALL_FILE)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CliError::input("malformed-token", "the token is not text; a JWT is ASCII"))?;
    let trimmed = text.trim();
    let token = trimmed.strip_prefix("Bearer ").unwrap_or(trimmed).trim();
    if token.is_empty() {
        return Err(CliError::input(
            "malformed-token",
            format!("{} is empty", location.describe("standard input")),
        ));
    }
    Ok(token.to_owned())
}

/// "in 4m 59s" or "3m 2s ago".
fn relative(target: i64, now: i64) -> String {
    let delta = target.saturating_sub(now);
    let magnitude = delta.unsigned_abs();
    let text = if magnitude >= 86_400 {
        format!("{}d {}h", magnitude / 86_400, (magnitude % 86_400) / 3600)
    } else if magnitude >= 3600 {
        format!("{}h {}m", magnitude / 3600, (magnitude % 3600) / 60)
    } else if magnitude >= 60 {
        format!("{}m {}s", magnitude / 60, magnitude % 60)
    } else {
        format!("{magnitude}s")
    };
    match delta {
        0 => "now".to_owned(),
        1.. => format!("in {text}"),
        _ => format!("{text} ago"),
    }
}

fn times(claims: Option<&Value>, now: i64) -> (String, Value) {
    let mut human = String::new();
    let mut json = Map::new();
    for (name, label) in [("iat", "issued"), ("nbf", "not before"), ("exp", "expires")] {
        let Some(value) = claims.and_then(|c| c.get(name)) else {
            continue;
        };
        match value.as_i64() {
            Some(seconds) => {
                let _ = writeln!(
                    human,
                    "  {:<12}{} ({})",
                    format!("{label}:"),
                    format_unix(seconds),
                    relative(seconds, now)
                );
                json.insert(
                    name.to_owned(),
                    json!({"unix": seconds, "utc": format_unix(seconds), "relative": relative(seconds, now)}),
                );
            }
            None => {
                let _ = writeln!(
                    human,
                    "  {:<12}not an integer NumericDate (verifiers reject this)",
                    format!("{label}:")
                );
                json.insert(name.to_owned(), json!({"unix": null, "invalid": true}));
            }
        }
    }
    (human, Value::Object(json))
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

const NOT_VERIFIED: &str = "NOT VERIFIED: the signature was not checked, and anyone can write a token \
that says this. Use `latticegate jwt verify` to decide whether to trust it.";

pub(crate) fn inspect(args: &JwtInspectArgs) -> Result<Report, CliError> {
    let location = Location::parse(&args.token);
    let token = read_token(&location)?;
    let parts = decode_parts(&token)?;
    let alg_name = parts
        .header
        .get("alg")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let algorithm = alg_name.as_deref().and_then(Algorithm::from_name);
    let now = now();
    let mut notes = vec![NOT_VERIFIED.to_owned()];
    notes.extend(parts.duplicate_note.clone());
    match (&alg_name, algorithm) {
        (Some(name), _) if name == "none" => {
            notes.push("alg is \"none\": this token is unsigned".to_owned())
        }
        (Some(_), Some(a)) if !a.is_post_quantum() => {
            notes.push(format!("{a} is quantum-vulnerable"))
        }
        (Some(name), None) => notes.push(format!(
            "alg {name:?} is not an algorithm latticegate verifies"
        )),
        (None, _) => notes.push("the header has no \"alg\"".to_owned()),
        _ => {}
    }
    if let Some(expected) = algorithm.and_then(Algorithm::signature_len) {
        if expected != parts.signature_bytes {
            notes.push(format!(
                "the signature is {} bytes; {} signatures are {expected}",
                parts.signature_bytes,
                algorithm.map_or("", Algorithm::name)
            ));
        }
    }
    if let Some(member) = ["jwk", "jku", "x5u", "x5c"]
        .iter()
        .find(|m| parts.header.get(**m).is_some())
    {
        notes.push(format!(
            "the header carries \"{member}\"; latticegate never takes the verification key from the token"
        ));
    }
    let (times_human, times_json) = times(parts.payload.as_ref(), now);

    let mut human = String::from("UNVERIFIED: decoded without checking the signature\n\n");
    let _ = writeln!(
        human,
        "algorithm:  {}{}",
        alg_name.as_deref().unwrap_or("(none given)"),
        match algorithm {
            Some(a) if a.is_post_quantum() => " (post-quantum)",
            Some(_) => " (quantum-vulnerable)",
            None => "",
        }
    );
    let _ = writeln!(
        human,
        "size:       {} bytes (signature {} bytes)",
        token.len(),
        parts.signature_bytes
    );
    if !times_human.is_empty() {
        human.push_str("validity:\n");
        human.push_str(&times_human);
    }
    let _ = writeln!(human, "header:\n{}", pretty(&parts.header));
    match &parts.payload {
        Some(payload) => {
            let _ = writeln!(human, "claims:\n{}", pretty(payload));
        }
        None => {
            let _ = writeln!(human, "payload: {} bytes, not JSON", parts.payload_bytes);
        }
    }
    let json = json!({
        "verified": false,
        "warning": NOT_VERIFIED,
        "algorithm": alg_name,
        "post_quantum": algorithm.map(Algorithm::is_post_quantum),
        "token_bytes": token.len(),
        "signature_bytes": parts.signature_bytes,
        "header": parts.header,
        "claims": parts.payload,
        "times": times_json,
    });
    Ok(Report::new(human, json).warnings(notes))
}

/// The allow-list for `jwt verify`, and where it came from.
struct AllowList {
    algorithms: Vec<Algorithm>,
    source: String,
    profile: Option<latticegate_policy::Profile>,
}

fn allow_list(args: &JwtVerifyArgs) -> Result<(AllowList, Vec<String>), CliError> {
    let mut warnings = Vec::new();
    let explicit = args
        .alg
        .iter()
        .map(|name| jose_algorithm(name))
        .collect::<Result<Vec<_>, _>>()?;
    let profile = match (&args.profile, explicit.is_empty()) {
        (Some(name), _) => Some(profile(name)?),
        (None, true) => Some(profile("pq-web")?),
        (None, false) => None,
    };
    let today = CivilDate::today_utc();
    let from_profile: Vec<Algorithm> = profile
        .as_ref()
        .map(|p| {
            p.accepted_for_verification(today)
                .into_iter()
                .filter_map(|a| Algorithm::from_name(a.name))
                .collect()
        })
        .unwrap_or_default();
    let (mut algorithms, source) = if explicit.is_empty() {
        let profile_name = profile.as_ref().map_or("", |p| p.name());
        let mut list: Vec<Algorithm> = from_profile
            .iter()
            .copied()
            .filter(|a| a.is_post_quantum())
            .collect();
        if args.accept_classical {
            list.extend(
                from_profile
                    .iter()
                    .copied()
                    .filter(|a| !a.is_post_quantum()),
            );
        }
        (list, format!("profile {profile_name}"))
    } else {
        if let Some(profile) = &profile {
            if let Some(outside) = explicit.iter().find(|a| !from_profile.contains(a)) {
                return Err(CliError::usage(format!(
                    "--alg {outside} is not accepted by profile {} on {today}",
                    profile.name()
                ))
                .hint(format!(
                    "the profile accepts {}; drop --profile to use your --alg list alone",
                    from_profile
                        .iter()
                        .map(|a| a.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        (explicit.clone(), "--alg".to_owned())
    };
    algorithms.dedup();
    if let Some(classical) = algorithms.iter().find(|a| !a.is_post_quantum()) {
        if !args.accept_classical {
            return Err(CliError::usage(format!(
                "{classical} is quantum-vulnerable and is not accepted by default"
            ))
            .hint(
                "to accept existing classical tokens during a migration, add --accept-classical",
            ));
        }
    }
    if args.accept_classical {
        if !cfg!(feature = "classical") {
            return Err(CliError::usage(
                "--accept-classical needs a build with the `classical` feature, which this one is not",
            )
            .hint("rebuild with: cargo build --release -p latticegate-cli --features classical"));
        }
        if algorithms.iter().all(|a| a.is_post_quantum()) {
            warnings.push(
                "--accept-classical has no effect: the allow-list has no classical algorithm"
                    .to_owned(),
            );
        } else {
            warnings.push(format!(
                "accepting quantum-vulnerable algorithms ({}) during a migration; anyone who can \
                 forge them can forge tokens for this issuer",
                algorithms
                    .iter()
                    .filter(|a| !a.is_post_quantum())
                    .map(|a| a.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if algorithms.is_empty() {
        return Err(CliError::usage("the allow-list is empty")
            .hint("name algorithms with --alg, or choose a profile"));
    }
    Ok((
        AllowList {
            algorithms,
            source,
            profile,
        },
        warnings,
    ))
}

fn rejection(
    error: &latticegate_jose::Error,
    allow: &AllowList,
    max_len: Option<usize>,
) -> CliError {
    use latticegate_jose::Error as E;
    let names = allow
        .algorithms
        .iter()
        .map(|a| a.name())
        .collect::<Vec<_>>()
        .join(", ");
    let (message, hint): (String, Option<String>) = match error {
        E::TokenTooLarge { len, max } => (
            format!("the token is {len} bytes, more than the {max}-byte limit"),
            Some(match max_len {
                Some(_) => "the limit is the profile's maximum token size; `latticegate doctor` shows which limits such tokens break".to_owned(),
                None => "tokens this large break common header limits; see `latticegate doctor`".to_owned(),
            }),
        ),
        E::AlgorithmNotAllowed { algorithm } if algorithm != "none" => (
            format!("the token's algorithm {algorithm:?} is not in the allow-list ({names}, from {})", allow.source),
            Some("if you expect this algorithm, pass --alg for it or choose a profile that accepts it".to_owned()),
        ),
        E::UnknownIssuer { issuer } => (
            format!("the token's issuer \"{issuer}\" is not the one given with --issuer"),
            Some("check --issuer against the token's iss (`latticegate jwt inspect`)".to_owned()),
        ),
        E::KeyNotFound { .. } | E::AmbiguousKey { .. } => (
            error.to_string(),
            Some("pass the issuer's public key or JWK Set with --key; `latticegate jwk thumbprint` prints a key's kid".to_owned()),
        ),
        E::AudienceMismatch | E::MissingClaim("aud") => (
            error.to_string(),
            Some("pass the audience this service answers to with --audience (`latticegate jwt inspect` shows the token's aud)".to_owned()),
        ),
        E::Expired { .. } => (error.to_string(), Some("issue a new token".to_owned())),
        E::InvalidSignature => (
            "the signature does not verify: the token was modified, or was signed by another key".to_owned(),
            None,
        ),
        _ => (error.to_string(), None),
    };
    let kind = match error.kind() {
        ErrorKind::Malformed => "malformed",
        ErrorKind::Key => "key",
        ErrorKind::Policy => "policy",
        ErrorKind::Signature => "signature",
        ErrorKind::Configuration => "configuration",
        ErrorKind::Random => "random",
        _ => "other",
    };
    let mut err = CliError::negative("token-rejected", format!("token rejected: {message}"))
        .detail("valid", false)
        .detail("kind", kind);
    if let Some(hint) = hint {
        err = err.hint(hint);
    }
    err
}

pub(crate) fn verify(args: &JwtVerifyArgs) -> Result<Report, CliError> {
    let key_location = Location::parse(&args.key);
    let token_location = Location::parse(&args.token);
    if key_location == Location::Std && token_location == Location::Std {
        return Err(CliError::usage(
            "the key and the token cannot both come from standard input",
        ));
    }
    let (allow, mut warnings) = allow_list(args)?;
    let hint_alg = match allow.algorithms.as_slice() {
        [only] if only.is_post_quantum() => Some(Alg::Sig(keys::sig_alg(*only)?)),
        _ => None,
    };
    // The allow-list's only algorithm is assumed for a hex key (which does
    // not record one); any other key is checked against the allow-list
    // below, which names the list and its source.
    let loaded = keys::load_assuming_for_hex("trusted key", &key_location, hint_alg)?;
    let mut issuer = Issuer::new(args.issuer.clone());
    let key_description = match loaded.key {
        KeyFile::Set(set) => {
            for skipped in set.skipped() {
                warnings.push(format!(
                    "JWK Set key #{}{} skipped: {}",
                    skipped.index,
                    skipped
                        .kid
                        .as_ref()
                        .map(|k| format!(" (kid {k:?})"))
                        .unwrap_or_default(),
                    keys::cli_wording(skipped.reason)
                ));
            }
            if set.is_empty() {
                let reasons = std::mem::take(&mut warnings)
                    .into_iter()
                    .filter(|w| w.starts_with("JWK Set key #"))
                    .collect::<Vec<_>>();
                let mut message = format!(
                    "the JWK Set in {} has no key latticegate can use",
                    key_location.describe("standard input")
                );
                if !reasons.is_empty() {
                    let _ = write!(message, ": {}", reasons.join("; "));
                }
                return Err(CliError::input("no-usable-keys", message)
                    .hint("a JWK Set for `jwt verify` needs public ML-DSA keys (kty AKP, RFC 9964); `latticegate jwk public --set` writes one")
                    .detail("skipped", reasons));
            }
            let text = format!("JWK Set with {} usable key(s)", set.len());
            issuer = issuer.key_set(set);
            text
        }
        other => {
            let loaded = keys::Loaded {
                key: other,
                format: loaded.format,
                warnings: Vec::new(),
            };
            match keys::expect_public(loaded, &key_location, "token verification")? {
                PublicKey::Sig { key, kid } => {
                    let jose_key = keys::to_jose_verifying(&key, kid.as_deref())?;
                    if !allow.algorithms.contains(&jose_key.algorithm()) {
                        return Err(CliError::usage(format!(
                            "the key is {}, which the allow-list ({}, from {}) does not include, \
                             so no token could verify",
                            key.algorithm(),
                            allow
                                .algorithms
                                .iter()
                                .map(|a| a.name())
                                .collect::<Vec<_>>()
                                .join(", "),
                            allow.source
                        ))
                        .hint(format!(
                            "allow it with --alg {}, or choose a profile that accepts it with \
                             --profile (for ML-DSA-87: cnsa2-strict or nist-default)",
                            key.algorithm()
                        )));
                    }
                    let text = format!("{} key {}", key.algorithm(), jose_key.kid());
                    issuer = issuer.key(jose_key);
                    text
                }
                PublicKey::Kem(k) => {
                    return Err(CliError::input(
                        "wrong-key-kind",
                        format!(
                            "{} is an {} key; tokens are verified with ML-DSA keys",
                            key_location.describe("standard input"),
                            k.algorithm()
                        ),
                    ));
                }
            }
        }
    };
    let mut builder = Verifier::builder()
        .allow(&allow.algorithms)
        .issuer(issuer)
        .leeway(args.leeway);
    if args.any_audience {
        builder = builder.any_audience();
        warnings.push("--any-audience: the token's aud is not checked".to_owned());
    }
    for audience in &args.audience {
        builder = builder.audience(audience.clone());
    }
    if args.accept_classical {
        builder = builder.phase(MigrationPhase::AcceptClassicalAndPostQuantum);
    }
    if let Some(typ) = &args.require_type {
        builder = builder.require_type(typ.clone());
    }
    if let Some(at) = args.now {
        builder = builder.clock(FixedClock(at));
        warnings.push(format!(
            "verifying as of {} (--now), not the current time",
            format_unix(at)
        ));
    }
    let max_len = allow
        .profile
        .as_ref()
        .map(|p| p.tokens().max_token_bytes.value);
    if let Some(max) = max_len {
        builder = builder.max_token_len(max);
    }
    let verifier = builder.build().map_err(|e| {
        CliError::usage(format!("the verifier cannot be configured: {e}")).hint(
            "check that --key holds a key of an algorithm in the allow-list (--alg or --profile)",
        )
    })?;
    let token = read_token(&token_location)?;
    let verified = verifier
        .verify(&token)
        .map_err(|e| rejection(&e, &allow, max_len))?;
    if !verified.post_quantum {
        warnings.push(format!(
            "accepted a token signed with {}, which is quantum-vulnerable, only because of --accept-classical",
            verified.algorithm
        ));
    }
    let parts = decode_parts(&token)?;
    let claims = parts.payload.clone().unwrap_or(Value::Null);
    let now = args.now.unwrap_or_else(now);
    let (times_human, times_json) = times(Some(&claims), now);

    let mut human = format!(
        "Valid token.\n  algorithm:  {} ({})\n  issuer:     {}\n  key:        {}\n",
        verified.algorithm,
        if verified.post_quantum {
            "post-quantum"
        } else {
            "QUANTUM-VULNERABLE"
        },
        verified.issuer,
        key_description,
    );
    if let Some(sub) = claims.get("sub").and_then(Value::as_str) {
        // A verified token's claims are still the issuer's (or its users')
        // text: never send control characters to the terminal.
        let shown: String = sub
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        let _ = writeln!(human, "  subject:    {shown}");
    }
    let _ = writeln!(
        human,
        "  allow-list: {} (from {})",
        allow
            .algorithms
            .iter()
            .map(|a| a.name())
            .collect::<Vec<_>>()
            .join(", "),
        allow.source
    );
    human.push_str(&times_human);
    let _ = writeln!(human, "claims:\n{}", pretty(&claims));
    let json = json!({
        "valid": true,
        "algorithm": verified.algorithm.name(),
        "post_quantum": verified.post_quantum,
        "issuer": verified.issuer,
        "kid": verified.key_id,
        "allow_list": allow.algorithms.iter().map(|a| a.name()).collect::<Vec<_>>(),
        "allow_list_source": allow.source,
        "header": parts.header,
        "claims": claims,
        "times": times_json,
    });
    Ok(Report::new(human, json).warnings(warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_get_a_lifetime_only_when_they_need_one() {
        let map = |text: &str| crate::json::parse_object(text.as_bytes()).unwrap();
        let (claims, added) = prepare_claims(map(r#"{"iss":"a"}"#), None, 1000).unwrap();
        assert_eq!((claims.iat, claims.exp), (Some(1000), Some(1300)));
        assert_eq!(added, ["iat", "exp"]);
        let (claims, added) = prepare_claims(map(r#"{"exp":5}"#), None, 1000).unwrap();
        assert_eq!((claims.iat, claims.exp), (None, Some(5)));
        assert!(added.is_empty());
        let (claims, added) =
            prepare_claims(map(r#"{"iat":900,"exp":5}"#), Some(60), 1000).unwrap();
        assert_eq!((claims.iat, claims.exp), (Some(900), Some(960)));
        assert!(added.is_empty());
        assert!(prepare_claims(map(r#"{"exp":"soon"}"#), None, 0).is_err());
        assert!(prepare_claims(map(r#"{"exp":1.5}"#), None, 0).is_err());
    }

    #[test]
    fn relative_times() {
        assert_eq!(relative(100, 100), "now");
        assert_eq!(relative(400, 100), "in 5m 0s");
        assert_eq!(relative(0, 7200), "2h 0m ago");
        assert_eq!(relative(i64::MAX, i64::MIN), relative(i64::MAX, i64::MIN));
    }

    #[test]
    fn token_parts_reject_shapes() {
        assert!(decode_parts("a.b").is_err());
        assert!(decode_parts("a.b.c.d.e").unwrap_err().code == "encrypted-token");
        assert!(decode_parts("!!.e30.").is_err());
        // {"alg":"none"} . {} . (empty signature)
        let parts = decode_parts("eyJhbGciOiJub25lIn0.e30.").unwrap();
        assert_eq!(parts.header["alg"], "none");
        assert_eq!(parts.signature_bytes, 0);
    }
}
