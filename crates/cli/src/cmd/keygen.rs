//! `latticegate keygen`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use latticegate::{DecapsulationKey, SigningKey};
use latticegate_policy::{CivilDate, Role};
use serde_json::json;

use crate::cli::KeygenArgs;
use crate::cmd::profile;
use crate::error::{CliError, Exit, from_core};
use crate::files::{self, Location, Mode, Target, WriteOptions};
use crate::keys::{self, Alg, KeyFormat, PrivateKey, SigPrivate};
use crate::output::Report;

/// `key.jwk` -> `key.pub.jwk`; `key` -> `key.pub`.
pub(crate) fn public_path_for(private: &Path) -> PathBuf {
    let mut name = OsString::new();
    match (private.file_stem(), private.extension()) {
        (Some(stem), Some(extension)) => {
            name.push(stem);
            name.push(".pub.");
            name.push(extension);
        }
        _ => {
            name.push(private.file_name().unwrap_or_default());
            name.push(".pub");
        }
    }
    private.with_file_name(name)
}

pub(crate) fn run(args: &KeygenArgs, json_mode: bool) -> Result<Report, CliError> {
    let profile = args.profile.as_deref().map(profile).transpose()?;
    let alg = match (&args.alg, &profile) {
        (Some(name), _) => Alg::parse(name)?,
        (None, Some(profile)) => Alg::parse(profile.default_signature().name)?,
        (None, None) => Alg::Sig(latticegate::SignatureAlgorithm::default()),
    };
    let today = CivilDate::today_utc();
    if let Some(profile) = &profile {
        let role = match alg {
            Alg::Sig(_) => Role::Sign,
            Alg::Kem(_) => Role::KeyEstablishment,
        };
        let decision = profile
            .decide(alg.name(), role, today)
            .map_err(|e| CliError::usage(e.to_string()))?;
        if decision.is_denied() {
            return Err(CliError::negative(
                "policy-denied",
                format!("profile {} does not allow {} for {role} on {today}: {decision}", profile.name(), alg.name()),
            )
            .hint(format!(
                "leave out --alg to get the profile's default ({}), or run `latticegate policy show {}`",
                profile.default_signature().name,
                profile.name()
            )));
        }
    }
    if let Alg::Kem(kem) = alg {
        if kem.seed_len().is_none() {
            return Err(CliError::usage(format!(
                "{kem} keys are ephemeral TLS 1.3 key shares and have no file format"
            ))
            .hint("for a stored KEM key use ML-KEM-768, or X-Wing for a hybrid"));
        }
    }
    let format = args.format.unwrap_or(match alg {
        Alg::Sig(a) if a.is_slh_dsa() => KeyFormat::Pem,
        Alg::Sig(_) => KeyFormat::Jwk,
        Alg::Kem(_) => KeyFormat::Pem,
    });
    if let (Alg::Sig(a), KeyFormat::Jwk) = (alg, format) {
        if a.is_slh_dsa() {
            return Err(CliError::usage(format!(
                "{a} keys have no JWK form: {}",
                keys::NO_JOSE_FOR_SLH_DSA
            ))
            .hint("use --format pem (the default for SLH-DSA keys) or --format hex; for a JWK use ML-DSA (for example --alg ML-DSA-65)"));
        }
    }
    if let (Alg::Kem(kem), KeyFormat::Jwk) = (alg, format) {
        return Err(CliError::usage(format!(
            "JWK is defined for ML-DSA keys only (RFC 9964); {kem} has no JWK form"
        ))
        .hint("use --format pem (the default for ML-KEM keys) or --format hex"));
    }

    let private_location = Location::parse(&args.out);
    if json_mode && private_location == Location::Std {
        return Err(CliError::usage(
            "--json prints its report on standard output, so the private key cannot go there too",
        )
        .hint("write the private key to a file with --out FILE"));
    }
    let public_location = match (&args.public_out, &private_location) {
        (Some(path), _) => Location::parse(path),
        (None, Location::Path(path)) => Location::Path(public_path_for(path)),
        (None, Location::Std) => {
            return Err(CliError::usage(
                "--out - needs --public-out, to say where the public key goes",
            )
            .hint("for example: --out - --public-out issuer.pub.jwk"));
        }
    };
    let write = WriteOptions {
        force: args.write.force,
        force_terminal: args.write.force_terminal,
    };
    // Refuse now what writing would refuse later (the same file under two
    // spellings, an existing file, a key to a terminal), so that no key is
    // generated for nothing.
    let private_target = Target {
        what: "private key",
        location: &private_location,
        mode: Mode::Secret,
    };
    let public_target = Target {
        what: "public key",
        location: &public_location,
        mode: Mode::Public,
    };
    files::check_outputs(&[private_target, public_target], write)?;

    let private = match alg {
        Alg::Sig(a) => PrivateKey::Sig(SigPrivate {
            key: SigningKey::generate(a).map_err(|e| from_core(&e, "key generation"))?,
            kid: None,
        }),
        Alg::Kem(a) => PrivateKey::Kem(
            DecapsulationKey::generate(a).map_err(|e| from_core(&e, "key generation"))?,
        ),
    };
    let public = private.public()?;
    let private_text = keys::encode_private(&private, format)?;
    let public_text = keys::encode_public(&public, format)?;
    // The RFC 7638 thumbprint is a JOSE notion: ML-DSA keys only.
    let kid = match &private {
        PrivateKey::Sig(k) if !k.key.algorithm().is_slh_dsa() => {
            Some(keys::to_jose_verifying(&k.key.verifying_key(), None)?.thumbprint())
        }
        PrivateKey::Sig(_) | PrivateKey::Kem(_) => None,
    };

    // Both files or neither: a failure (or refusal) while writing the
    // public key removes the private key written by this run.
    files::write_outputs(
        &[
            (private_target, private_text.as_bytes()),
            (public_target, public_text.as_bytes()),
        ],
        write,
    )?;

    let private_name = private_location.describe("standard output");
    let public_name = public_location.describe("standard output");
    let mut human = format!(
        "Generated an {} key pair ({} format).\n",
        alg.name(),
        format.name()
    );
    human.push_str(&format!(
        "  private key: {private_name}{}   keep it secret\n",
        if matches!(private_location, Location::Path(_)) {
            format!(" ({})", files::SECRET_FILE_NOTE)
        } else {
            String::new()
        }
    ));
    human.push_str(&format!("  public key:  {public_name}\n"));
    if let Some(kid) = &kid {
        human.push_str(&format!("  key ID:      {kid}   (RFC 7638 thumbprint)\n"));
    }
    if format == KeyFormat::Hex {
        human.push_str(&format!(
            "  Hex files do not record the algorithm: pass --alg {} when you use them.\n",
            alg.name()
        ));
    }
    if let Alg::Sig(a) = alg {
        if a.is_slh_dsa() {
            human.push_str(&format!(
                "  {a} signatures are {} bytes; they are for detached signatures (files, \
                 releases, documents), not tokens.\n",
                a.signature_len()
            ));
        }
    }
    match (alg, &private_location) {
        (Alg::Sig(a), Location::Path(_)) if a.is_slh_dsa() => human.push_str(&format!(
            "Next: latticegate sign --key {private_name} --out FILE.sig FILE\n"
        )),
        (Alg::Sig(_), Location::Path(_)) => human.push_str(&format!(
            "Next: latticegate jwt sign --key {private_name} --claims claims.json\n"
        )),
        (Alg::Kem(_), Location::Path(_)) => human.push_str(&format!(
            "Next: latticegate kem encapsulate --key {public_name} --ciphertext-out ct.bin --secret-out secret.bin\n"
        )),
        _ => {}
    }

    let json = json!({
        "algorithm": alg.name(),
        "kind": alg.kind(),
        "format": format.name(),
        "private_key": private_name,
        "public_key": public_name,
        "public_key_text": public_text,
        "kid": kid,
        "profile": profile.as_ref().map(|p| p.name().to_owned()),
    });
    let mut report = Report::new(human, json).exit(Exit::Success);
    // The private key went to standard output: keep the summary off it.
    report.human_to_stderr = private_location == Location::Std || public_location == Location::Std;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_paths() {
        assert_eq!(
            public_path_for(Path::new("issuer.jwk")),
            PathBuf::from("issuer.pub.jwk")
        );
        assert_eq!(
            public_path_for(Path::new("dir/key.pem")),
            PathBuf::from("dir/key.pub.pem")
        );
        assert_eq!(public_path_for(Path::new("key")), PathBuf::from("key.pub"));
        assert_eq!(
            public_path_for(Path::new(".hidden")),
            PathBuf::from(".hidden.pub")
        );
    }
}
