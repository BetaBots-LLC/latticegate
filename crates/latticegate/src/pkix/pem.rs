//! PEM (RFC 7468) with constant-time Base64.
//!
//! Encoding writes the strict form of RFC 7468, Section 3: 64 characters
//! per line, LF line endings, a trailing newline. Decoding accepts exactly
//! one block with the expected label, optionally surrounded by whitespace,
//! and ignores whitespace (spaces, tabs, CR, LF) inside the Base64 body as
//! RFC 7468's lax parsing allows; it rejects explanatory text, headers
//! (RFC 1421 `Proc-Type` and the like) and anything after the block.
//!
//! The Base64 alphabet is decoded with `base64ct`, which neither branches
//! nor indexes tables on the characters, so that decoding a private key
//! does not leak it through timing. Locating whitespace does branch on
//! each character, which reveals only where the line breaks are.

use base64ct::{Base64, Encoding};
use zeroize::Zeroize;

use crate::Error;
use crate::secret::{SecretBytes, SecretString};

/// The label of a PKCS#8 private key (RFC 7468, Section 10).
pub(crate) const PRIVATE_KEY: &str = "PRIVATE KEY";
/// The label of a SubjectPublicKeyInfo (RFC 7468, Section 13).
pub(crate) const PUBLIC_KEY: &str = "PUBLIC KEY";

fn invalid(reason: &'static str) -> Error {
    Error::InvalidEncoding { reason }
}

/// Encodes `der` as a PEM block with `label`. The result is as secret as
/// `der`.
pub(crate) fn encode(label: &str, der: &[u8]) -> SecretString {
    let mut base64 = Base64::encode_string(der);
    let lines = base64.len().div_ceil(64);
    let mut out = String::with_capacity(base64.len() + lines + 2 * (label.len() + 17));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in base64.as_bytes().chunks(64) {
        // Base64 output is ASCII, so every chunk is valid UTF-8.
        out.push_str(core::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    base64.zeroize();
    SecretString::from_string(out)
}

/// Decodes the single PEM block in `text`, which must have `label`.
pub(crate) fn decode(text: &str, label: &'static str) -> Result<SecretBytes, Error> {
    let text = text.trim_matches(is_pem_whitespace);
    let body = text
        .strip_prefix("-----BEGIN ")
        .ok_or_else(|| invalid("PEM: the text does not start with -----BEGIN"))?;
    let (found_label, body) = body
        .split_once("-----")
        .ok_or_else(|| invalid("PEM: unterminated BEGIN line"))?;
    if found_label != label {
        return Err(wrong_label(found_label, label));
    }
    let end = format!("-----END {label}-----");
    let body = body
        .strip_suffix(end.as_str())
        .ok_or_else(|| invalid("PEM: missing or mismatched END line, or text after it"))?;
    if body.contains(':') {
        return Err(Error::UnsupportedEncoding {
            reason: "PEM headers (RFC 1421 Proc-Type, DEK-Info) are not supported; \
                     decrypt the key and export it as unencrypted PKCS#8",
        });
    }
    if body.contains('-') {
        return Err(invalid(
            "PEM: more than one block, or a stray '-' in the body",
        ));
    }
    // Copy the Base64 characters, without whitespace, into a buffer that is
    // wiped on drop. The capacity is enough, so the vector never reallocates
    // (which would leave an unwiped copy behind).
    let mut compact = Vec::with_capacity(body.len());
    for &byte in body.as_bytes() {
        if !is_pem_whitespace(char::from(byte)) {
            compact.push(byte);
        }
    }
    let compact = SecretBytes::from_vec(compact);
    let mut out = SecretBytes::from_vec(vec![0u8; compact.len() / 4 * 3]);
    let decoded_len = Base64::decode(compact.as_bytes(), out.as_mut_bytes())
        .map_err(|_| invalid("PEM: the body is not valid padded Base64"))?
        .len();
    if decoded_len == 0 {
        return Err(invalid("PEM: empty body"));
    }
    // Truncating keeps the allocation; the whole capacity is wiped on drop.
    out.truncate(decoded_len);
    Ok(out)
}

/// Whitespace that RFC 7468 parsers accept: space, tab, CR, LF.
fn is_pem_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// The error for a PEM block with the wrong label, with advice for the
/// labels people commonly have.
fn wrong_label(found: &str, expected: &'static str) -> Error {
    match found {
        "ENCRYPTED PRIVATE KEY" => Error::UnsupportedEncoding {
            reason: "encrypted PKCS#8 (ENCRYPTED PRIVATE KEY) is not supported; decrypt it \
                     first, for example with `openssl pkcs8 -in key.pem -out plain.pem`",
        },
        "PRIVATE KEY" => invalid("PEM: this is a private key (PRIVATE KEY), not a public key"),
        "PUBLIC KEY" => invalid("PEM: this is a public key (PUBLIC KEY), not a private key"),
        "CERTIFICATE" => invalid(
            "PEM: this is a certificate; extract its public key (SubjectPublicKeyInfo) first",
        ),
        _ if expected == PRIVATE_KEY => {
            invalid("PEM: expected the label PRIVATE KEY (PKCS#8, RFC 7468 Section 10)")
        }
        _ => invalid(
            "PEM: expected the label PUBLIC KEY (SubjectPublicKeyInfo, RFC 7468 Section 13)",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_line_length() {
        let der: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let pem = encode(PUBLIC_KEY, &der);
        for line in pem.as_str().lines() {
            assert!(line.len() <= 64);
        }
        assert!(pem.as_str().ends_with("-----END PUBLIC KEY-----\n"));
        assert_eq!(
            decode(pem.as_str(), PUBLIC_KEY).unwrap().as_bytes(),
            &der[..]
        );
        // CRLF and surrounding whitespace are accepted.
        let crlf = pem.as_str().replace('\n', "\r\n");
        assert_eq!(
            decode(&format!("\n  {crlf}\n"), PUBLIC_KEY)
                .unwrap()
                .as_bytes(),
            &der[..]
        );
    }

    #[test]
    fn malformed_blocks_are_rejected() {
        let pem = encode(PRIVATE_KEY, b"abcdef");
        let text = pem.as_str();
        assert!(decode(text, PUBLIC_KEY).is_err());
        assert!(decode(&text.replace("BEGIN", "BEGINX"), PRIVATE_KEY).is_err());
        assert!(decode(&format!("{text}{text}"), PRIVATE_KEY).is_err());
        assert!(decode(&format!("comment\n{text}"), PRIVATE_KEY).is_err());
        assert!(decode(&format!("{text}trailing"), PRIVATE_KEY).is_err());
        assert!(decode(&text.replace("YWJj", "YW*j"), PRIVATE_KEY).is_err());
        assert!(
            decode(
                "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----",
                PRIVATE_KEY
            )
            .is_err()
        );
        let headers = "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nYWJj\n-----END PRIVATE KEY-----";
        assert!(matches!(
            decode(headers, PRIVATE_KEY),
            Err(Error::UnsupportedEncoding { .. })
        ));
        let encrypted =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nYWJj\n-----END ENCRYPTED PRIVATE KEY-----";
        assert!(matches!(
            decode(encrypted, PRIVATE_KEY),
            Err(Error::UnsupportedEncoding { .. })
        ));
    }
}
