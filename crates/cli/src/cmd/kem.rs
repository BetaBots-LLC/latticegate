//! `latticegate kem encapsulate` and `latticegate kem decapsulate`.

use serde_json::json;
use zeroize::Zeroizing;

use crate::cli::{DecapsulateArgs, EncapsulateArgs};
use crate::encoding::{base64_encode, decode_blob, hex_encode};
use crate::error::{CliError, from_core};
use crate::files::{self, Location, MAX_SMALL_FILE, Mode, Target, WriteOptions};
use crate::keys::{self, Alg, PrivateKey, PublicKey};
use crate::output::Report;

fn options(write: crate::cli::WriteFlags) -> WriteOptions {
    WriteOptions {
        force: write.force,
        force_terminal: write.force_terminal,
    }
}

/// A shared secret as it is written: raw bytes to a file (0600), hex to
/// standard output (refused on a terminal without --force-terminal).
fn secret_bytes(location: &Location, secret: &[u8]) -> Zeroizing<Vec<u8>> {
    match location {
        Location::Std => {
            let mut text = Zeroizing::new(Vec::with_capacity(secret.len() * 2 + 1));
            text.extend_from_slice(hex_encode(secret).as_bytes());
            text.push(b'\n');
            text
        }
        Location::Path(_) => Zeroizing::new(secret.to_vec()),
    }
}

const fn secret_target(location: &Location) -> Target<'_> {
    Target {
        what: "shared secret",
        location,
        mode: Mode::Secret,
    }
}

fn check_json_stdout(json_mode: bool, location: &Location, what: &str) -> Result<(), CliError> {
    if json_mode && *location == Location::Std {
        return Err(CliError::usage(format!(
            "--json prints its report on standard output, so the {what} cannot go there too"
        ))
        .hint("write it to a file"));
    }
    Ok(())
}

pub(crate) fn encapsulate(args: &EncapsulateArgs, json_mode: bool) -> Result<Report, CliError> {
    let key_location = Location::parse(&args.key);
    let ciphertext_location = Location::parse(&args.ciphertext_out);
    let secret_location = Location::parse(&args.secret_out);
    check_json_stdout(json_mode, &secret_location, "shared secret")?;
    let write = options(args.write);
    // Refuse now what writing would refuse later, before any key is read.
    let ciphertext_target = Target {
        what: "ciphertext",
        location: &ciphertext_location,
        mode: Mode::Public,
    };
    files::check_outputs(&[ciphertext_target, secret_target(&secret_location)], write)?;
    let alg = args.alg.as_deref().map(Alg::parse).transpose()?;
    let loaded = keys::load("encapsulation key", &key_location, alg)?;
    let key = match keys::expect_public(loaded, &key_location, "encapsulation")? {
        PublicKey::Kem(key) => key,
        PublicKey::Sig { key, .. } => {
            return Err(CliError::input(
                "wrong-key-kind",
                format!(
                    "{} is an {} key; encapsulation needs an ML-KEM public key",
                    key_location.describe("standard input"),
                    key.algorithm()
                ),
            )
            .hint("make one with: latticegate keygen --alg ML-KEM-768 --out receiver.pem"));
        }
    };
    let (ciphertext, secret) = key
        .encapsulate()
        .map_err(|e| from_core(&e, "encapsulation"))?;
    let algorithm = key.algorithm();

    let ciphertext_b64 = base64_encode(&ciphertext);
    // Both files or neither. A ciphertext for standard output is printed
    // (Base64) with the report instead.
    let secret_out = secret_bytes(&secret_location, secret.as_bytes());
    let mut outputs = vec![(secret_target(&secret_location), secret_out.as_slice())];
    if let Location::Path(_) = ciphertext_location {
        outputs.push((ciphertext_target, ciphertext.as_slice()));
    }
    files::write_outputs(&outputs, write)?;
    let summary = format!(
        "Encapsulated with {algorithm}: {}-byte ciphertext to {}, {}-byte shared secret to {}.",
        ciphertext.len(),
        ciphertext_location.describe("standard output (Base64)"),
        secret.len(),
        secret_location.describe("standard output (hex)"),
    );
    let json = json!({
        "algorithm": algorithm.name(),
        "ciphertext_bytes": ciphertext.len(),
        "ciphertext_file": ciphertext_location.describe("-"),
        "ciphertext_base64": ciphertext_b64,
        "shared_secret_bytes": secret.len(),
        "shared_secret_file": secret_location.describe("-"),
    });
    let report = if ciphertext_location == Location::Std {
        // The ciphertext is the data on standard output; the summary goes
        // to standard error.
        if !json_mode {
            crate::output::note(&summary);
        }
        Report::new(ciphertext_b64, json)
    } else {
        let mut report = Report::new(summary, json);
        report.human_to_stderr = secret_location == Location::Std;
        report
    };
    Ok(report)
}

pub(crate) fn decapsulate(args: &DecapsulateArgs, json_mode: bool) -> Result<Report, CliError> {
    let key_location = Location::parse(&args.key);
    let ciphertext_location = Location::parse(&args.ciphertext);
    let secret_location = Location::parse(&args.secret_out);
    if key_location == Location::Std && ciphertext_location == Location::Std {
        return Err(CliError::usage(
            "the key and the ciphertext cannot both come from standard input",
        ));
    }
    check_json_stdout(json_mode, &secret_location, "shared secret")?;
    let write = options(args.write);
    files::check_outputs(&[secret_target(&secret_location)], write)?;
    let alg = args.alg.as_deref().map(Alg::parse).transpose()?;
    let loaded = keys::load("decapsulation key", &key_location, alg)?;
    let warnings = loaded.warnings.clone();
    let key = match keys::expect_private(loaded, &key_location, "decapsulation")? {
        PrivateKey::Kem(key) => key,
        PrivateKey::Sig(k) => {
            return Err(CliError::input(
                "wrong-key-kind",
                format!(
                    "{} is an {} key; decapsulation needs an ML-KEM private key",
                    key_location.describe("standard input"),
                    k.key.algorithm()
                ),
            ));
        }
    };
    let algorithm = key.algorithm();
    let raw = files::read_public("ciphertext", &ciphertext_location, MAX_SMALL_FILE)?;
    let ciphertext = decode_blob(&raw, algorithm.ciphertext_len()).map_err(|why| {
        CliError::input(
            "invalid-ciphertext",
            format!(
                "{} is not an {algorithm} ciphertext: {why}",
                ciphertext_location.describe("standard input")
            ),
        )
    })?;
    let secret = key
        .decapsulate(&ciphertext)
        .map_err(|e| from_core(&e, "decapsulation"))?;
    let secret_out = secret_bytes(&secret_location, secret.as_bytes());
    files::write_outputs(
        &[(secret_target(&secret_location), secret_out.as_slice())],
        write,
    )?;
    let human = format!(
        "Decapsulated with {algorithm}: {}-byte shared secret written to {}.\n\
         Decapsulation never reports a modified ciphertext (implicit rejection): compare the \
         secrets, or use them, to find out.",
        secret.len(),
        secret_location.describe("standard output")
    );
    let json = json!({
        "algorithm": algorithm.name(),
        "ciphertext_bytes": ciphertext.len(),
        "shared_secret_bytes": secret.len(),
        "shared_secret_file": secret_location.describe("-"),
    });
    let mut report = Report::new(human, json).warnings(warnings);
    report.human_to_stderr = secret_location == Location::Std;
    Ok(report)
}
