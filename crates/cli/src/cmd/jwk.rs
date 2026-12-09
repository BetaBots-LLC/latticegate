//! `latticegate jwk thumbprint` and `latticegate jwk public`.

use latticegate::VerifyingKey;
use latticegate_jose::JwkSet;
use serde_json::{Value, json};

use crate::cli::{JwkPublicArgs, JwkThumbprintArgs};
use crate::error::CliError;
use crate::files::{self, Location, Mode, WriteOptions};
use crate::keys::{self, Alg, KeyFile};
use crate::output::Report;

/// The ML-DSA public key (and JWK `kid`, if any) in a key file of any
/// kind. Nothing secret leaves this function.
fn ml_dsa_public(
    location: &Location,
    alg: Option<&String>,
) -> Result<(VerifyingKey, Option<String>, Vec<String>), CliError> {
    let alg = alg.map(|name| Alg::parse(name)).transpose()?;
    let loaded = keys::load("key", location, alg)?;
    let warnings = loaded.warnings.clone();
    let public = match loaded.key {
        KeyFile::Private(private) => private.public()?,
        KeyFile::Public(public) => public,
        KeyFile::Set(_) => {
            return Err(CliError::input(
                "jwk-set-given",
                format!(
                    "{} is a JWK Set; pass a single key",
                    location.describe("standard input")
                ),
            ));
        }
    };
    match public {
        keys::PublicKey::Sig { key, .. } if key.algorithm().is_slh_dsa() => {
            Err(keys::no_jose_for_slh_dsa(key.algorithm()))
        }
        keys::PublicKey::Sig { key, kid } => Ok((key, kid, warnings)),
        keys::PublicKey::Kem(k) => Err(CliError::input(
            "wrong-key-kind",
            format!(
                "{} is an {} key; JWKs are defined for ML-DSA keys only (RFC 9964)",
                location.describe("standard input"),
                k.algorithm()
            ),
        )),
    }
}

pub(crate) fn thumbprint(args: &JwkThumbprintArgs) -> Result<Report, CliError> {
    let location = Location::parse(&args.key);
    let (key, kid, warnings) = ml_dsa_public(&location, args.alg.as_ref())?;
    let thumbprint = keys::to_jose_verifying(&key, None)?.thumbprint();
    let json = json!({
        "algorithm": key.algorithm().name(),
        "thumbprint": thumbprint,
        "thumbprint_uri": format!("urn:ietf:params:oauth:jwk-thumbprint:sha-256:{thumbprint}"),
        "kid": kid.clone().unwrap_or_else(|| thumbprint.clone()),
    });
    Ok(Report::new(thumbprint, json).warnings(warnings))
}

pub(crate) fn public(args: &JwkPublicArgs, json_mode: bool) -> Result<Report, CliError> {
    let location = Location::parse(&args.key);
    let out = args.out.as_ref().map(Location::parse);
    if let Some(out) = &out {
        files::refuse_json_stdout(
            json_mode,
            out,
            if args.set { "JWK Set" } else { "public JWK" },
            if args.set { "jwk_set" } else { "jwk" },
        )?;
    }
    let (key, kid, warnings) = ml_dsa_public(&location, args.alg.as_ref())?;
    let jose_key = keys::to_jose_verifying(&key, kid.as_deref())?;
    let kid = jose_key.kid().to_owned();
    let text = if args.set {
        JwkSet::new().with_key(jose_key).to_json()
    } else {
        jose_key.to_jwk()
    };
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let mut human = text.clone();
    let mut human_to_stderr = false;
    if let Some(out) = &out {
        let mut data = text;
        data.push('\n');
        files::write_output(
            if args.set { "JWK Set" } else { "public JWK" },
            out,
            data.as_bytes(),
            Mode::Public,
            WriteOptions {
                force: args.force,
                force_terminal: false,
            },
        )?;
        human = format!(
            "Wrote the public {} of the {} key {kid} to {}.",
            if args.set { "JWK Set" } else { "JWK" },
            key.algorithm(),
            out.describe("standard output")
        );
        // The JWK itself is the data on standard output.
        human_to_stderr = *out == Location::Std;
    }
    let json = json!({
        "algorithm": key.algorithm().name(),
        "kid": kid,
        "jwk": if args.set { Value::Null } else { value.clone() },
        "jwk_set": if args.set { value } else { Value::Null },
        "file": args.out.as_ref().map(|o| Location::parse(o).describe("-")),
    });
    let mut report = Report::new(human, json).warnings(warnings);
    report.human_to_stderr = human_to_stderr;
    Ok(report)
}
