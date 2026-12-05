//! `latticegate sign` and `latticegate verify`: detached ML-DSA signatures.
//!
//! The message is streamed through FIPS 204's external-μ interface
//! (`VerifyingKey::mu_hasher`, then `SigningKey::sign_mu` or
//! `VerifyingKey::verify_mu`), which gives exactly the pure ML-DSA
//! signature of the whole message in constant memory.

use std::io::Read;

use latticegate::{SigningKey, VerifyingKey};
use serde_json::json;

use crate::cli::{ContextArgs, SignArgs, VerifyArgs};
use crate::encoding::{base64_encode, decode_blob, hex_decode};
use crate::error::{CliError, from_core};
use crate::files::{self, Location, MAX_SMALL_FILE, Mode, WriteOptions};
use crate::keys::{self, Alg, PrivateKey, PublicKey};
use crate::output::Report;

/// The context string, at most 255 bytes (FIPS 204, Section 5.2).
pub(crate) fn context_bytes(args: &ContextArgs) -> Result<Vec<u8>, CliError> {
    let bytes = match (&args.context, &args.context_hex) {
        (Some(text), _) => text.as_bytes().to_vec(),
        (None, Some(hex)) => hex_decode(hex.as_bytes())
            .ok_or_else(|| CliError::usage("--context-hex is not valid hex"))?
            .to_vec(),
        (None, None) => Vec::new(),
    };
    if bytes.len() > 255 {
        return Err(CliError::usage(format!(
            "the context string is {} bytes; FIPS 204 allows at most 255",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn parse_alg(alg: Option<&String>) -> Result<Option<Alg>, CliError> {
    alg.map(|name| Alg::parse(name)).transpose()
}

/// μ for `message` under `key` and `context`, streaming the input.
fn stream_mu(
    key: &VerifyingKey,
    context: &[u8],
    location: &Location,
) -> Result<([u8; 64], u64), CliError> {
    let mut hasher = key
        .mu_hasher(context)
        .map_err(|e| from_core(&e, "context"))?;
    let mut input = files::open_stream("message", location)?;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = input.read(&mut buffer).map_err(|e| {
            CliError::input(
                "read-failed",
                format!(
                    "could not read {}: {e}",
                    location.describe("standard input")
                ),
            )
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total.saturating_add(read as u64);
    }
    Ok((hasher.finalize(), total))
}

fn signing_key(loaded: keys::Loaded, location: &Location) -> Result<SigningKey, CliError> {
    match keys::expect_private(loaded, location, "signing")? {
        PrivateKey::Sig(k) => Ok(k.key),
        PrivateKey::Kem(k) => Err(CliError::input(
            "wrong-key-kind",
            format!(
                "{} is an {} key, which cannot sign",
                location.describe("standard input"),
                k.algorithm()
            ),
        )
        .hint("sign with an ML-DSA key: latticegate keygen --alg ML-DSA-65 --out signer.jwk")),
    }
}

pub(crate) fn sign(args: &SignArgs, json_mode: bool) -> Result<Report, CliError> {
    let key_location = Location::parse(&args.key);
    let message = Location::parse(&args.file);
    let out = args.out.as_ref().map(Location::parse);
    if let Some(out) = &out {
        files::refuse_json_stdout(json_mode, out, "signature", "signature_base64")?;
    }
    if key_location == Location::Std && message == Location::Std {
        return Err(CliError::usage(
            "the key and the message cannot both come from standard input",
        ));
    }
    let context = context_bytes(&args.context)?;
    let loaded = keys::load("signing key", &key_location, parse_alg(args.alg.as_ref())?)?;
    let mut warnings = loaded.warnings.clone();
    let key = signing_key(loaded, &key_location)?;
    let (mu, message_len) = stream_mu(&key.verifying_key(), &context, &message)?;
    if message == Location::Std && message_len == 0 {
        // A script that forgot the FILE argument signs an empty standard
        // input; say so rather than hand back a signature of nothing.
        warnings.push(
            "the message read from standard input is empty (0 bytes): this signature covers the \
             empty message; name the file to sign, for example `latticegate sign --key KEY FILE`"
                .to_owned(),
        );
    }
    let signature = key.sign_mu(&mu).map_err(|e| from_core(&e, "signing"))?;
    let encoded = base64_encode(&signature);

    let human = match &out {
        Some(out) => {
            files::write_output(
                "signature",
                out,
                &signature,
                Mode::Public,
                WriteOptions {
                    force: args.force,
                    force_terminal: false,
                },
            )?;
            format!(
                "Signed {} ({message_len} bytes) with {}: {} bytes of signature written to {}.",
                message.describe("standard input"),
                key.algorithm(),
                signature.len(),
                out.describe("standard output")
            )
        }
        None => encoded.clone(),
    };
    let json = json!({
        "algorithm": key.algorithm().name(),
        "message": message.describe("-"),
        "message_bytes": message_len,
        "context_bytes": context.len(),
        "signature_bytes": signature.len(),
        "signature_base64": encoded,
        "signature_file": args.out.as_ref().map(|o| Location::parse(o).describe("-")),
        "hedged": true,
    });
    let mut report = Report::new(human, json).warnings(warnings);
    // With --out -, the raw signature is the data on standard output.
    report.human_to_stderr = out == Some(Location::Std);
    Ok(report)
}

pub(crate) fn verify(args: &VerifyArgs) -> Result<Report, CliError> {
    let key_location = Location::parse(&args.key);
    let signature_location = Location::parse(&args.signature);
    let message = Location::parse(&args.file);
    let from_stdin = [&key_location, &signature_location, &message]
        .iter()
        .filter(|l| ***l == Location::Std)
        .count();
    if from_stdin > 1 {
        return Err(CliError::usage(
            "only one of --key, --signature and the message can come from standard input",
        ));
    }
    let context = context_bytes(&args.context)?;
    let loaded = keys::load("public key", &key_location, parse_alg(args.alg.as_ref())?)?;
    let key = match keys::expect_public(loaded, &key_location, "verification")? {
        PublicKey::Sig { key, .. } => key,
        PublicKey::Kem(k) => {
            return Err(CliError::input(
                "wrong-key-kind",
                format!(
                    "{} is an {} key, which cannot verify signatures",
                    key_location.describe("standard input"),
                    k.algorithm()
                ),
            ));
        }
    };
    let raw = files::read_public("signature", &signature_location, MAX_SMALL_FILE)?;
    let signature = decode_blob(&raw, key.algorithm().signature_len()).map_err(|why| {
        CliError::input(
            "invalid-signature-encoding",
            format!(
                "{} is not an {} signature: {why}",
                signature_location.describe("standard input"),
                key.algorithm()
            ),
        )
        .hint("check that the signature was made with this key's algorithm")
    })?;
    let (mu, message_len) = stream_mu(&key, &context, &message)?;
    let algorithm = key.algorithm().name();
    match key.verify_mu(&mu, &signature) {
        Ok(()) => {
            let human = format!(
                "Valid {algorithm} signature over {} ({message_len} bytes).",
                message.describe("standard input")
            );
            let json = json!({
                "valid": true,
                "algorithm": algorithm,
                "message": message.describe("-"),
                "message_bytes": message_len,
                "context_bytes": context.len(),
            });
            Ok(Report::new(human, json))
        }
        Err(_) => Err(CliError::negative(
            "invalid-signature",
            format!(
                "the signature is NOT valid for {} with this {algorithm} key{}",
                message.describe("standard input"),
                if context.is_empty() {
                    " and the empty context"
                } else {
                    " and this context"
                }
            ),
        )
        .hint("the message, the key or the context string differs from what was signed")
        .detail("valid", false)
        .detail("algorithm", algorithm)),
    }
}
