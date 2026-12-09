//! Key files: detecting their format, loading them, and writing them.
//!
//! Formats, detected from the contents:
//!
//! - **JWK** (`{ ... }`): an `AKP` key (RFC 9964) for ML-DSA, private (with
//!   `priv`, the 32-byte seed) or public; or a JWK Set (`{"keys": [...]}`),
//!   for `jwt verify`.
//! - **PEM**: `PRIVATE KEY` (PKCS#8, RFC 9881 / RFC 9935; the seed form is
//!   written, all three forms are read) or `PUBLIC KEY`
//!   (SubjectPublicKeyInfo). The same structures in binary DER are read too.
//! - **hex**: the raw seed or the raw public key. Hex files do not record
//!   the algorithm, so loading one needs `--alg`.
//!
//! Private keys are seeds (ADR 0004). Every buffer that holds a seed or an
//! encoded private key is wiped when dropped.

use latticegate::{
    DecapsulationKey, EncapsulationKey, KemAlgorithm, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use latticegate_jose::JwkSet;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::encoding::{hex_decode, hex_encode};
use crate::error::{CliError, from_core};
use crate::files::{self, Location};

/// The file formats `keygen` and `jwk public` write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum KeyFormat {
    /// JSON Web Key, key type AKP (RFC 9964). ML-DSA only.
    Jwk,
    /// PEM: PKCS#8 (private, seed form) and SubjectPublicKeyInfo (public).
    Pem,
    /// The raw seed and the raw public key, as hex. Does not record the
    /// algorithm.
    Hex,
}

impl KeyFormat {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Jwk => "jwk",
            Self::Pem => "pem",
            Self::Hex => "hex",
        }
    }
}

/// A post-quantum algorithm the tool has keys for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Alg {
    Sig(SignatureAlgorithm),
    Kem(KemAlgorithm),
}

impl Alg {
    /// Parses an algorithm name (`ML-DSA-65`, `ML-KEM-768`, ...).
    pub(crate) fn parse(name: &str) -> Result<Self, CliError> {
        match SignatureAlgorithm::from_name(name) {
            Ok(algorithm) => Ok(Self::Sig(algorithm)),
            Err(latticegate::Error::WrongAlgorithmKind { .. }) => KemAlgorithm::from_name(name)
                .map(Self::Kem)
                .map_err(|e| from_core(&e, "--alg")),
            Err(error @ latticegate::Error::AlgorithmNotEnabled { .. }) => {
                Err(from_core(&error, "--alg"))
            }
            Err(error) => {
                let classical = latticegate_policy::lookup(name)
                    .is_ok_and(|a| a.quantum == latticegate_policy::QuantumStatus::Vulnerable);
                let mut err = CliError::usage(format!("--alg: {error}"));
                if classical {
                    err = err.hint(
                        "latticegate makes post-quantum keys only; classical algorithms are \
                         accepted only by `jwt verify --accept-classical`, during a migration",
                    );
                } else {
                    err = err.hint("run `latticegate info` for the algorithms in this build");
                }
                Err(err)
            }
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Sig(a) => a.name(),
            Self::Kem(a) => a.name(),
        }
    }

    pub(crate) const fn kind(self) -> &'static str {
        match self {
            Self::Sig(_) => "signature",
            Self::Kem(_) => "key-encapsulation",
        }
    }
}

/// An ML-DSA private key, with the key ID its JWK carried (if any).
pub(crate) struct SigPrivate {
    pub(crate) key: SigningKey,
    pub(crate) kid: Option<String>,
}

pub(crate) enum PrivateKey {
    Sig(SigPrivate),
    Kem(DecapsulationKey),
}

impl PrivateKey {
    pub(crate) fn alg(&self) -> Alg {
        match self {
            Self::Sig(k) => Alg::Sig(k.key.algorithm()),
            Self::Kem(k) => Alg::Kem(k.algorithm()),
        }
    }

    pub(crate) fn public(&self) -> Result<PublicKey, CliError> {
        Ok(match self {
            Self::Sig(k) => PublicKey::Sig {
                key: k.key.verifying_key(),
                kid: k.kid.clone(),
            },
            Self::Kem(k) => PublicKey::Kem(k.encapsulation_key()),
        })
    }
}

pub(crate) enum PublicKey {
    Sig {
        key: VerifyingKey,
        kid: Option<String>,
    },
    Kem(EncapsulationKey),
}

impl PublicKey {
    pub(crate) fn alg(&self) -> Alg {
        match self {
            Self::Sig { key, .. } => Alg::Sig(key.algorithm()),
            Self::Kem(k) => Alg::Kem(k.algorithm()),
        }
    }
}

pub(crate) enum KeyFile {
    Private(PrivateKey),
    Public(PublicKey),
    Set(JwkSet),
}

/// A loaded key file.
pub(crate) struct Loaded {
    pub(crate) key: KeyFile,
    pub(crate) format: &'static str,
    pub(crate) warnings: Vec<String>,
}

fn not_a_key(location: &Location, why: &str) -> CliError {
    CliError::input(
        "invalid-key",
        format!(
            "{} is not a key file latticegate can read: {why}",
            location.describe("standard input")
        ),
    )
    .hint("latticegate reads JWK (kty AKP), PEM (PRIVATE KEY / PUBLIC KEY), DER and hex key files")
}

fn key_error(location: &Location, error: &latticegate::Error) -> CliError {
    from_core(
        error,
        &format!("key {}", location.describe("standard input")),
    )
}

/// A latticegate-jose message without its advice in Rust API terms
/// (`use VerifyingKey::from_jwk`), which means nothing to a CLI user.
pub(crate) fn cli_wording(message: &str) -> String {
    let mut text = message.to_owned();
    for advice in [
        ", or use SigningKey::from_jwk",
        "; use VerifyingKey::from_jwk",
        "; use SigningKey::from_jwk",
    ] {
        text = text.replace(advice, "");
    }
    text
}

fn jose_key_error(location: &Location, error: &latticegate_jose::Error) -> CliError {
    let mut err = CliError::input(
        "invalid-key",
        format!(
            "key {}: {}",
            location.describe("standard input"),
            cli_wording(&error.to_string())
        ),
    );
    if error.to_string().contains("kty") {
        err = err.hint("latticegate reads ML-DSA JWKs (\"kty\": \"AKP\", RFC 9964)");
    }
    err
}

/// Loads a key file. `alg` is required for hex files and, when given,
/// must match the key.
pub(crate) fn load(what: &str, location: &Location, alg: Option<Alg>) -> Result<Loaded, CliError> {
    load_inner(what, location, alg, alg)
}

/// Loads a key file whose algorithm the user did not name: `hex_alg` is
/// used only to read a hex file (which does not record its algorithm), and
/// is not checked against a key that names its own algorithm. The caller
/// checks the key's algorithm against what it accepts.
pub(crate) fn load_assuming_for_hex(
    what: &str,
    location: &Location,
    hex_alg: Option<Alg>,
) -> Result<Loaded, CliError> {
    load_inner(what, location, hex_alg, None)
}

fn load_inner(
    what: &str,
    location: &Location,
    hex_alg: Option<Alg>,
    expected: Option<Alg>,
) -> Result<Loaded, CliError> {
    let data = files::read_secret(what, location)?;
    let (key, format) = parse_key_expecting(location, &data, hex_alg, expected)?;
    let mut warnings = Vec::new();
    if matches!(key, KeyFile::Private(_)) {
        warnings.extend(files::shared_permissions_warning(location));
    }
    Ok(Loaded {
        key,
        format,
        warnings,
    })
}

/// Parses the contents of a key file (`location` is only used in
/// messages). `alg` is required for hex keys and, when given, must match.
#[cfg(test)]
pub(crate) fn parse_key(
    location: &Location,
    data: &[u8],
    alg: Option<Alg>,
) -> Result<(KeyFile, &'static str), CliError> {
    parse_key_expecting(location, data, alg, alg)
}

fn parse_key_expecting(
    location: &Location,
    data: &[u8],
    alg: Option<Alg>,
    expected: Option<Alg>,
) -> Result<(KeyFile, &'static str), CliError> {
    let (key, format) = match core::str::from_utf8(data) {
        Ok(text) => {
            let trimmed = text.trim_start();
            if trimmed.starts_with("-----BEGIN ") {
                (load_pem(location, text)?, "pem")
            } else if trimmed.starts_with('{') {
                (load_json(location, text)?, "jwk")
            } else if trimmed.is_empty() {
                return Err(not_a_key(location, "the file is empty"));
            } else {
                (load_hex(location, text, alg)?, "hex")
            }
        }
        Err(_) => (load_der(location, data)?, "der"),
    };
    if let Some(expected) = expected {
        let found = match &key {
            KeyFile::Private(k) => Some(k.alg()),
            KeyFile::Public(k) => Some(k.alg()),
            KeyFile::Set(_) => None,
        };
        if let Some(found) = found {
            if found != expected {
                return Err(CliError::input(
                    "wrong-algorithm",
                    format!(
                        "the key in {} is {}, but --alg {} was given",
                        location.describe("standard input"),
                        found.name(),
                        expected.name()
                    ),
                )
                .hint(
                    "use the key made for that algorithm, or drop --alg to accept the key's own",
                ));
            }
        }
    }
    Ok((key, format))
}

fn load_pem(location: &Location, text: &str) -> Result<KeyFile, CliError> {
    let label = text
        .trim_start()
        .strip_prefix("-----BEGIN ")
        .and_then(|rest| rest.split_once("-----"))
        .map(|(label, _)| label)
        .unwrap_or("");
    match label {
        "PRIVATE KEY" => match SigningKey::from_pkcs8_pem_any_algorithm(text) {
            Ok(key) => Ok(KeyFile::Private(PrivateKey::Sig(SigPrivate { key, kid: None }))),
            Err(latticegate::Error::WrongAlgorithmKind { .. }) => {
                DecapsulationKey::from_pkcs8_pem_any_algorithm(text)
                    .map(|k| KeyFile::Private(PrivateKey::Kem(k)))
                    .map_err(|e| key_error(location, &e))
            }
            Err(e) => Err(key_error(location, &e)),
        },
        "PUBLIC KEY" => match VerifyingKey::from_public_key_pem_any_algorithm(text) {
            Ok(key) => Ok(KeyFile::Public(PublicKey::Sig { key, kid: None })),
            Err(latticegate::Error::WrongAlgorithmKind { .. }) => {
                EncapsulationKey::from_public_key_pem_any_algorithm(text)
                    .map(|k| KeyFile::Public(PublicKey::Kem(k)))
                    .map_err(|e| key_error(location, &e))
            }
            Err(e) => Err(key_error(location, &e)),
        },
        "ENCRYPTED PRIVATE KEY" => Err(CliError::input(
            "encrypted-key",
            format!("{} is an encrypted PKCS#8 key, which latticegate does not decrypt", location.describe("standard input")),
        )
        .hint("decrypt it to a file only you can read (for example with `openssl pkcs8`), or keep keys in a secret manager")),
        other => Err(not_a_key(
            location,
            &format!("its PEM label is {:?}, expected PRIVATE KEY or PUBLIC KEY", truncate(other, 40)),
        )),
    }
}

fn load_der(location: &Location, der: &[u8]) -> Result<KeyFile, CliError> {
    if let Ok(key) = SigningKey::from_pkcs8_der_any_algorithm(der) {
        return Ok(KeyFile::Private(PrivateKey::Sig(SigPrivate {
            key,
            kid: None,
        })));
    }
    if let Ok(key) = DecapsulationKey::from_pkcs8_der_any_algorithm(der) {
        return Ok(KeyFile::Private(PrivateKey::Kem(key)));
    }
    if let Ok(key) = VerifyingKey::from_public_key_der_any_algorithm(der) {
        return Ok(KeyFile::Public(PublicKey::Sig { key, kid: None }));
    }
    if let Ok(key) = EncapsulationKey::from_public_key_der_any_algorithm(der) {
        return Ok(KeyFile::Public(PublicKey::Kem(key)));
    }
    Err(not_a_key(
        location,
        "it is binary data but not a PKCS#8 or SubjectPublicKeyInfo key of an algorithm in this build",
    ))
}

/// Removes a JWK's `priv` member into a buffer that is wiped when dropped
/// (so it is wiped on every path), and reports whether there was one.
fn take_private(object: &mut Map<String, Value>) -> Option<Zeroizing<String>> {
    match object.remove("priv")? {
        Value::String(private) => Some(Zeroizing::new(private)),
        other => {
            drop(other);
            Some(Zeroizing::new(String::new()))
        }
    }
}

/// JWK members that hold private or symmetric key material: `priv` (AKP,
/// RFC 9964), `d` (EC, OKP and RSA), `k` (oct) and RSA's CRT members
/// (RFC 7518, Section 6).
const PRIVATE_MEMBERS: [&str; 9] = ["priv", "d", "k", "p", "q", "dp", "dq", "qi", "oth"];

/// Removes every private member of a JWK into wiped buffers, and reports
/// whether there was one.
fn take_any_private(object: &mut Map<String, Value>) -> bool {
    let mut found = false;
    for name in PRIVATE_MEMBERS {
        if let Some(value) = object.remove(name) {
            found = true;
            if let Value::String(text) = value {
                drop(Zeroizing::new(text));
            }
        }
    }
    found
}

fn load_json(location: &Location, text: &str) -> Result<KeyFile, CliError> {
    // Decide by member names, read with the strict parser (no duplicate
    // members, JSON escapes decoded), never by searching the text. A
    // `priv` value is moved into a wiped buffer as soon as it is found.
    let mut object = crate::json::parse_object(text.as_bytes()).map_err(|why| {
        not_a_key(
            location,
            &format!("it starts like JSON but is not a JSON object: {why}"),
        )
    })?;
    if let Some(keys) = object.get_mut("keys") {
        let mut private = false;
        if let Value::Array(members) = keys {
            for member in members.iter_mut() {
                if let Value::Object(member) = member {
                    private |= take_any_private(member);
                }
            }
        }
        if private || take_any_private(&mut object) {
            return Err(CliError::input(
                "private-key-in-jwk-set",
                format!(
                    "{} is a JWK Set that contains private key material",
                    location.describe("standard input")
                ),
            )
            .hint(
                "a JWK Set is for publishing public keys: build it with `latticegate jwk public --set`",
            ));
        }
        drop(object);
        let set = JwkSet::from_json(text).map_err(|e| jose_key_error(location, &e))?;
        return Ok(KeyFile::Set(set));
    }
    if let Some(private) = take_private(&mut object) {
        let kid = match object.remove("kid") {
            Some(Value::String(kid)) => Some(kid),
            _ => None,
        };
        drop(object);
        let jose_key = latticegate_jose::SigningKey::from_jwk(text)
            .map_err(|e| jose_key_error(location, &e))?;
        let algorithm = sig_alg(jose_key.algorithm())?;
        let seed = decode_seed(&private)
            .ok_or_else(|| not_a_key(location, "the priv member is not a 32-byte seed"))?;
        let key = SigningKey::from_seed(algorithm, seed.as_slice())
            .map_err(|e| key_error(location, &e))?;
        if key.verifying_key().to_bytes() != jose_key.verifying_key().to_bytes() {
            return Err(not_a_key(
                location,
                "the JWK's public and private parts disagree",
            ));
        }
        return Ok(KeyFile::Private(PrivateKey::Sig(SigPrivate { key, kid })));
    }
    let kid = match object.remove("kid") {
        Some(Value::String(kid)) => Some(kid),
        _ => None,
    };
    let jose_key =
        latticegate_jose::VerifyingKey::from_jwk(text).map_err(|e| jose_key_error(location, &e))?;
    let algorithm = sig_alg(jose_key.algorithm())?;
    let key = VerifyingKey::from_bytes(algorithm, &jose_key.to_bytes())
        .map_err(|e| key_error(location, &e))?;
    Ok(KeyFile::Public(PublicKey::Sig { key, kid }))
}

/// The 32-byte seed in a private JWK's `priv` member (base64url, no
/// padding), in a buffer that is wiped when dropped.
fn decode_seed(private: &str) -> Option<Zeroizing<[u8; 32]>> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let mut seed = Zeroizing::new([0u8; 32]);
    let decoded_len = Base64UrlUnpadded::decode(private.as_bytes(), &mut seed[..])
        .ok()?
        .len();
    (decoded_len == 32).then_some(seed)
}

fn load_hex(location: &Location, text: &str, alg: Option<Alg>) -> Result<KeyFile, CliError> {
    let bytes = hex_decode(text.as_bytes())
        .ok_or_else(|| not_a_key(location, "it is not JSON, PEM or hex"))?;
    let alg = alg.ok_or_else(|| {
        CliError::usage(format!(
            "{} is a hex key, and hex key files do not record their algorithm",
            location.describe("standard input")
        ))
        .hint("pass --alg with the algorithm the key was made for, for example --alg ML-DSA-65")
    })?;
    let wrong_length = |expected: String| {
        CliError::input(
            "invalid-key",
            format!(
                "the hex key in {} is {} bytes; {} keys are {expected}",
                location.describe("standard input"),
                bytes.len(),
                alg.name()
            ),
        )
    };
    Ok(match alg {
        Alg::Sig(a) => {
            if bytes.len() == a.seed_len() {
                let key = SigningKey::from_seed(a, &bytes).map_err(|e| key_error(location, &e))?;
                KeyFile::Private(PrivateKey::Sig(SigPrivate { key, kid: None }))
            } else if bytes.len() == a.verifying_key_len() {
                let key =
                    VerifyingKey::from_bytes(a, &bytes).map_err(|e| key_error(location, &e))?;
                KeyFile::Public(PublicKey::Sig { key, kid: None })
            } else {
                return Err(wrong_length(format!(
                    "{} (private seed) or {} (public)",
                    a.seed_len(),
                    a.verifying_key_len()
                )));
            }
        }
        Alg::Kem(a) => {
            if Some(bytes.len()) == a.seed_len() {
                let key =
                    DecapsulationKey::from_seed(a, &bytes).map_err(|e| key_error(location, &e))?;
                KeyFile::Private(PrivateKey::Kem(key))
            } else if bytes.len() == a.encapsulation_key_len() {
                let key =
                    EncapsulationKey::from_bytes(a, &bytes).map_err(|e| key_error(location, &e))?;
                KeyFile::Public(PublicKey::Kem(key))
            } else {
                return Err(wrong_length(match a.seed_len() {
                    Some(seed) => format!(
                        "{seed} (private seed) or {} (public)",
                        a.encapsulation_key_len()
                    ),
                    None => format!("{} (public)", a.encapsulation_key_len()),
                }));
            }
        }
    })
}

fn truncate(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The core algorithm for a JOSE ML-DSA algorithm.
pub(crate) fn sig_alg(
    algorithm: latticegate_jose::Algorithm,
) -> Result<SignatureAlgorithm, CliError> {
    SignatureAlgorithm::from_name(algorithm.name()).map_err(|_| {
        CliError::input(
            "not-post-quantum",
            format!("{algorithm} is not an ML-DSA algorithm"),
        )
    })
}

/// Why an SLH-DSA key has no JWK or JWT form, and what to use instead.
pub(crate) const NO_JOSE_FOR_SLH_DSA: &str = "no JOSE (JWK or JWS) identifier is registered for \
     SLH-DSA; the only document that defines one, draft-ietf-cose-sphincs-plus, is an \
     Internet-Draft";

/// The hint that goes with [`NO_JOSE_FOR_SLH_DSA`].
pub(crate) const SLH_DSA_INSTEAD: &str = "for SLH-DSA use PEM or hex key files and `latticegate \
     sign` / `latticegate verify` for detached signatures; for JWKs and JSON Web Tokens use \
     ML-DSA (for example --alg ML-DSA-65)";

/// The refusal of a JOSE operation (JWK, JWT) for an SLH-DSA key.
pub(crate) fn no_jose_for_slh_dsa(algorithm: SignatureAlgorithm) -> CliError {
    CliError::input(
        "wrong-key-kind",
        format!("{algorithm} keys have no JWK or JWT form: {NO_JOSE_FOR_SLH_DSA}"),
    )
    .hint(SLH_DSA_INSTEAD)
}

/// The JOSE algorithm for a core ML-DSA algorithm; an SLH-DSA key is
/// refused (see [`no_jose_for_slh_dsa`]).
pub(crate) fn jose_alg(
    algorithm: SignatureAlgorithm,
) -> Result<latticegate_jose::Algorithm, CliError> {
    if algorithm.is_slh_dsa() {
        return Err(no_jose_for_slh_dsa(algorithm));
    }
    latticegate_jose::Algorithm::from_name(algorithm.name())
        .ok_or_else(|| CliError::system("internal", format!("{algorithm} has no JOSE identifier")))
}

/// The JOSE signing key for an ML-DSA private key, keeping its key ID.
pub(crate) fn to_jose_signing(key: &SigPrivate) -> Result<latticegate_jose::SigningKey, CliError> {
    // First: an SLH-DSA key is refused for what it is.
    let algorithm = jose_alg(key.key.algorithm())?;
    let seed = key
        .key
        .to_seed()
        .map_err(|e| from_core(&e, "private key"))?;
    let mut array = Zeroizing::new([0u8; 32]);
    if seed.len() != array.len() {
        return Err(CliError::system(
            "internal",
            "unexpected ML-DSA seed length",
        ));
    }
    array.copy_from_slice(seed.as_bytes());
    let jose_key = latticegate_jose::SigningKey::from_seed(algorithm, &array)
        .map_err(|e| CliError::system("internal", e.to_string()))?;
    Ok(match &key.kid {
        Some(kid) => jose_key.with_kid(kid.clone()),
        None => jose_key,
    })
}

/// The JOSE verifying key for an ML-DSA public key, keeping its key ID.
pub(crate) fn to_jose_verifying(
    key: &VerifyingKey,
    kid: Option<&str>,
) -> Result<latticegate_jose::VerifyingKey, CliError> {
    let jose_key =
        latticegate_jose::VerifyingKey::from_bytes(jose_alg(key.algorithm())?, &key.to_bytes())
            .map_err(|e| CliError::system("internal", e.to_string()))?;
    Ok(match kid {
        Some(kid) => jose_key.with_kid(kid),
        None => jose_key,
    })
}

fn with_newline(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len() + 1));
    out.push_str(text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn no_jwk_for_kem(alg: KemAlgorithm) -> CliError {
    CliError::usage(format!(
        "JWK is defined for ML-DSA keys only (RFC 9964); {alg} has no JWK form"
    ))
    .hint("use --format pem (PKCS#8 / SubjectPublicKeyInfo) or --format hex")
}

/// The private key in `format`, in a string that is wiped when dropped.
pub(crate) fn encode_private(
    key: &PrivateKey,
    format: KeyFormat,
) -> Result<Zeroizing<String>, CliError> {
    match (key, format) {
        (PrivateKey::Sig(k), KeyFormat::Jwk) => Ok(with_newline(&to_jose_signing(k)?.to_jwk())),
        (PrivateKey::Sig(k), KeyFormat::Pem) => {
            let pem = k
                .key
                .to_pkcs8_pem()
                .map_err(|e| from_core(&e, "private key"))?;
            Ok(with_newline(pem.as_str()))
        }
        (PrivateKey::Sig(k), KeyFormat::Hex) => {
            let seed = k.key.to_seed().map_err(|e| from_core(&e, "private key"))?;
            Ok(with_newline(&hex_encode(seed.as_bytes())))
        }
        (PrivateKey::Kem(k), KeyFormat::Jwk) => Err(no_jwk_for_kem(k.algorithm())),
        (PrivateKey::Kem(k), KeyFormat::Pem) => {
            let pem = k.to_pkcs8_pem().map_err(|e| from_core(&e, "private key"))?;
            Ok(with_newline(pem.as_str()))
        }
        (PrivateKey::Kem(k), KeyFormat::Hex) => {
            let seed = k.to_seed().map_err(|e| from_core(&e, "private key"))?;
            Ok(with_newline(&hex_encode(seed.as_bytes())))
        }
    }
}

/// The public JWK of an ML-DSA public key.
pub(crate) fn public_jwk(key: &VerifyingKey, kid: Option<&str>) -> Result<String, CliError> {
    Ok(to_jose_verifying(key, kid)?.to_jwk())
}

/// The public key in `format`.
pub(crate) fn encode_public(key: &PublicKey, format: KeyFormat) -> Result<String, CliError> {
    let text = match (key, format) {
        (PublicKey::Sig { key, kid }, KeyFormat::Jwk) => public_jwk(key, kid.as_deref())?,
        (PublicKey::Sig { key, .. }, KeyFormat::Pem) => key.to_public_key_pem(),
        (PublicKey::Sig { key, .. }, KeyFormat::Hex) => hex_encode(&key.to_bytes()).to_string(),
        (PublicKey::Kem(k), KeyFormat::Jwk) => return Err(no_jwk_for_kem(k.algorithm())),
        (PublicKey::Kem(k), KeyFormat::Pem) => k
            .to_public_key_pem()
            .map_err(|e| from_core(&e, "public key"))?,
        (PublicKey::Kem(k), KeyFormat::Hex) => hex_encode(&k.to_bytes()).to_string(),
    };
    Ok(if text.ends_with('\n') {
        text
    } else {
        text + "\n"
    })
}

/// The loaded key as a private key, or an error that says what to pass.
pub(crate) fn expect_private(
    loaded: Loaded,
    location: &Location,
    purpose: &str,
) -> Result<PrivateKey, CliError> {
    match loaded.key {
        KeyFile::Private(key) => Ok(key),
        KeyFile::Public(_) | KeyFile::Set(_) => Err(CliError::input(
            "public-key-given",
            format!(
                "{} is a public key; {purpose} needs the private key",
                location.describe("standard input")
            ),
        )
        .hint("pass the private key file `latticegate keygen --out` wrote")),
    }
}

/// The loaded key as a public key. A private key is refused, so that
/// verifiers never get into the habit of holding private keys.
pub(crate) fn expect_public(
    loaded: Loaded,
    location: &Location,
    purpose: &str,
) -> Result<PublicKey, CliError> {
    match loaded.key {
        KeyFile::Public(key) => Ok(key),
        KeyFile::Private(_) => Err(CliError::input(
            "private-key-given",
            format!(
                "{} is a private key; {purpose} needs only the public key, and private keys should \
                 stay with the signer",
                location.describe("standard input")
            ),
        )
        .hint("pass the public key keygen wrote next to it (NAME.pub.EXT), or derive it with `latticegate jwk public`")),
        KeyFile::Set(_) => Err(CliError::input(
            "jwk-set-given",
            format!("{} is a JWK Set; {purpose} needs a single public key", location.describe("standard input")),
        )
        .hint("JWK Sets are accepted by `latticegate jwt verify`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_names() {
        assert_eq!(
            Alg::parse("ML-DSA-65").unwrap(),
            Alg::Sig(SignatureAlgorithm::MlDsa65)
        );
        assert_eq!(
            Alg::parse("ML-KEM-768").unwrap(),
            Alg::Kem(KemAlgorithm::MlKem768)
        );
        let error = Alg::parse("mldsa65").unwrap_err();
        assert!(error.message.contains("ML-DSA-65"), "{}", error.message);
        let error = Alg::parse("ES256").unwrap_err();
        assert!(error.hint.unwrap().contains("post-quantum keys only"));
    }
}
