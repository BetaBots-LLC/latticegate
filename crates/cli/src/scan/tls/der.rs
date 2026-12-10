//! A small DER reader: enough of X.509 (RFC 5280, Section 4.1) to describe
//! the certificate an endpoint presented, and to read ECDSA signatures
//! (RFC 3279, Section 2.2.3) and RSA public keys (RFC 8017, Appendix A.1.1)
//! for the verification algorithms of the TLS provider. It describes; it
//! never decides whether to trust anything (webpki does that).

/// One element: its tag, its contents, and what follows it.
pub(crate) fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        // DER: the long form only for 128 bytes or more, in as few bytes as
        // possible (X.690, Section 10.1).
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count || rest[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for byte in &rest[..count] {
            len = (len << 8) | usize::from(*byte);
        }
        if len < 0x80 {
            return None;
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The contents of the element with `tag` at the start of `input`, and
/// what follows.
pub(crate) fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, contents, rest) = element(input)?;
    (found == tag).then_some((contents, rest))
}

pub(crate) const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
pub(crate) const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;

/// An INTEGER's magnitude, without its sign byte.
pub(crate) fn unsigned(contents: &[u8]) -> &[u8] {
    match contents {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => contents,
    }
}

/// The magnitude of a positive INTEGER in minimal DER form; `None` for a
/// negative, empty or non-minimal encoding (X.690, Section 8.3.2).
pub(crate) fn positive(contents: &[u8]) -> Option<&[u8]> {
    match contents {
        [] => None,
        [first, ..] if first & 0x80 != 0 => None,
        [0, second, ..] if second & 0x80 == 0 => None,
        [0] => None,
        _ => Some(unsigned(contents)),
    }
}

/// An OBJECT IDENTIFIER in dotted form.
fn oid(contents: &[u8]) -> Option<String> {
    let mut parts: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for (index, byte) in contents.iter().enumerate() {
        value = value.checked_mul(128)? | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if parts.is_empty() {
                let first = if value < 80 { value / 40 } else { 2 };
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        } else if index + 1 == contents.len() {
            return None;
        }
    }
    (!parts.is_empty()).then(|| {
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".")
    })
}

/// An ECDSA-Sig-Value as the fixed-size `r ‖ s` of `field` bytes each.
pub(crate) fn ecdsa_signature(der: &[u8], field: usize) -> Option<Vec<u8>> {
    let (body, rest) = expect(der, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, body) = expect(body, INTEGER)?;
    let (s, body) = expect(body, INTEGER)?;
    if !body.is_empty() {
        return None;
    }
    let mut out = vec![0u8; 2 * field];
    for (index, value) in [positive(r)?, positive(s)?].into_iter().enumerate() {
        if value.len() > field {
            return None;
        }
        let end = (index + 1) * field;
        out[end - value.len()..end].copy_from_slice(value);
    }
    Some(out)
}

/// An RSAPublicKey: (modulus, exponent), big-endian, without sign bytes.
pub(crate) fn rsa_public_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (body, rest) = expect(der, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (n, body) = expect(body, INTEGER)?;
    let (e, body) = expect(body, INTEGER)?;
    if !body.is_empty() {
        return None;
    }
    Some((positive(n)?, positive(e)?))
}

/// What the report says about a certificate, and the parts needed to
/// check its signature with the next certificate of the chain.
#[derive(Clone, Debug, Default)]
pub(crate) struct CertificateInfo {
    pub(crate) serial: String,
    /// RFC 4514, with control, bidirectional and format characters escaped.
    pub(crate) subject: String,
    pub(crate) issuer: String,
    pub(crate) not_before: String,
    pub(crate) not_after: String,
    /// The signature algorithm of the issuer, by name (`sha256WithRSAEncryption`).
    pub(crate) signature_algorithm: String,
    pub(crate) signature_oid: String,
    /// The JOSE-named registry algorithm it is judged as (`RS256`,
    /// `PS384` from the RSASSA-PSS parameters, `ML-DSA-65`).
    pub(crate) judged_as: Option<&'static str>,
    /// The subject's key: `RSA 2048`, `EC P-256`, `Ed25519`, `ML-DSA-65`.
    pub(crate) public_key: String,
    /// The key's size in bits, where the key type has one.
    pub(crate) public_key_bits: Option<usize>,
    /// The DER of tbsCertificate, the contents of signatureAlgorithm, and
    /// the signature's bits: what the issuer signed and how.
    pub(crate) tbs: Vec<u8>,
    pub(crate) signature_algorithm_id: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    /// The contents of the subject key's AlgorithmIdentifier, and the key.
    pub(crate) spki_algorithm_id: Vec<u8>,
    pub(crate) spki_key: Vec<u8>,
}

/// The name of a signature algorithm OID, and the JOSE-named registry
/// algorithm with the same primitive and hash, which the report judges it
/// as. RSASSA-PSS is named by [`pss_parameters`].
pub(crate) fn signature_oid_name(oid: &str) -> (&'static str, Option<&'static str>) {
    match oid {
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", None),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption", Some("RS256")),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption", Some("RS384")),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption", Some("RS512")),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", None),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", None),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", Some("ES256")),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", Some("ES384")),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", Some("ES512")),
        "1.3.101.112" => ("Ed25519", Some("Ed25519")),
        "1.3.101.113" => ("Ed448", Some("Ed448")),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", Some("ML-DSA-44")),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", Some("ML-DSA-65")),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", Some("ML-DSA-87")),
        _ => ("unknown", None),
    }
}

/// RSASSA-PSS by its parameters (RFC 4055, Section 3.1): the three
/// AlgorithmIdentifiers webpki accepts, which fix SHA-256, -384 or -512 with
/// MGF1 of the same hash and a salt as long as the hash; anything else is not
/// named.
fn pss_parameters(algorithm_id: &[u8]) -> (&'static str, Option<&'static str>) {
    use rustls::pki_types::alg_id;
    if algorithm_id == alg_id::RSA_PSS_SHA256.as_ref() {
        ("RSASSA-PSS with SHA-256", Some("PS256"))
    } else if algorithm_id == alg_id::RSA_PSS_SHA384.as_ref() {
        ("RSASSA-PSS with SHA-384", Some("PS384"))
    } else if algorithm_id == alg_id::RSA_PSS_SHA512.as_ref() {
        ("RSASSA-PSS with SHA-512", Some("PS512"))
    } else {
        ("RSASSA-PSS with other parameters", None)
    }
}

/// An attribute value as RFC 4514, Section 2.4 writes it, and more: the
/// characters it names are escaped with `\`, and every control,
/// bidirectional and format character as `\XX` hex pairs of its UTF-8, so
/// that `CN=evil\, O=Google Trust Services` cannot pass for two attributes
/// and nothing reorders the text on a terminal.
fn rfc4514(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let last = value.chars().count().saturating_sub(1);
    for (index, c) in value.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
            || (index == 0 && (c == '#' || c == ' '))
            || (index == last && c == ' ');
        if super::super::text::is_unsafe(c) {
            let mut buffer = [0u8; 4];
            for byte in c.encode_utf8(&mut buffer).bytes() {
                out.push_str(&format!("\\{byte:02X}"));
            }
        } else if special {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// The text of a string attribute value (UTF8String, the ASCII types,
/// TeletexString as Latin-1 bytes, BMPString as UTF-16, UniversalString as
/// UTF-32), or `None` for a value of another type.
fn directory_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        0x0C | 0x12 | 0x13 | 0x14 | 0x16 | 0x1A => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        0x1E => {
            let units: Vec<u16> = bytes
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        0x1C => Some(
            bytes
                .chunks(4)
                .map(|c| {
                    let mut word = [0u8; 4];
                    word[..c.len()].copy_from_slice(c);
                    char::from_u32(u32::from_be_bytes(word)).unwrap_or('\u{FFFD}')
                })
                .collect(),
        ),
        _ => None,
    }
}

fn attribute_name(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        other => other,
    }
}

/// A Name in RFC 4514 form: the RDNs from the last to the first, separated
/// by `,`, the attributes of a multi-valued RDN by `+`, each value escaped
/// ([`rfc4514`]): `CN=example.com,O=Example,C=US`.
fn name_of(contents: &[u8]) -> Option<String> {
    let mut rdn_texts: Vec<String> = Vec::new();
    let mut rdns = contents;
    while !rdns.is_empty() {
        let (set, rest) = expect(rdns, SET)?;
        rdns = rest;
        let mut attributes = set;
        let mut parts = Vec::new();
        while !attributes.is_empty() {
            let (pair, rest) = expect(attributes, SEQUENCE)?;
            attributes = rest;
            let (id, value) = expect(pair, OID)?;
            let (tag, text, _) = element(value)?;
            let dotted = oid(id)?;
            let name = attribute_name(&dotted);
            // RFC 4514, Section 2.4: a type without a short name, or a value
            // that is not a string, is written as `#` and the hex of its
            // BER encoding.
            let shown = match directory_string(tag, text) {
                Some(text) if name != dotted => {
                    rfc4514(&text.chars().take(200).collect::<String>())
                }
                _ => {
                    let hex: String = value.iter().take(200).map(|b| format!("{b:02X}")).collect();
                    format!("#{hex}")
                }
            };
            parts.push(format!("{name}={shown}"));
        }
        rdn_texts.push(parts.join("+"));
    }
    rdn_texts.reverse();
    Some(rdn_texts.join(","))
}

/// UTCTime (`YYMMDDHHMMSSZ`, RFC 5280, Section 4.1.2.5.1) or
/// GeneralizedTime (`YYYYMMDDHHMMSSZ`) as `YYYY-MM-DDTHH:MM:SSZ`.
fn time(tag: u8, contents: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(contents).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let full = match (tag, digits.len()) {
        (0x17, 12) => {
            let year: u32 = digits[..2].parse().ok()?;
            format!("{}{digits}", if year >= 50 { "19" } else { "20" })
        }
        (0x18, 14) => digits.to_owned(),
        _ => return None,
    };
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &full[0..4],
        &full[4..6],
        &full[6..8],
        &full[8..10],
        &full[10..12],
        &full[12..14]
    ))
}

fn curve_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.132.0.10" => "secp256k1",
        _ => "unknown curve",
    }
}

/// The subject public key: (description, bits).
fn public_key(spki: &[u8]) -> Option<(String, Option<usize>)> {
    let (algorithm, rest) = expect(spki, SEQUENCE)?;
    let (bits, _) = expect(rest, BIT_STRING)?;
    let key = bits.get(1..)?;
    let (id, params) = expect(algorithm, OID)?;
    let id = oid(id)?;
    Some(match id.as_str() {
        "1.2.840.113549.1.1.1" => {
            let (n, _) = rsa_public_key(key)?;
            let leading = n.first().map_or(0, |b| b.leading_zeros());
            let bits = n.len() * 8 - usize::try_from(leading).unwrap_or(0);
            (format!("RSA {bits}"), Some(bits))
        }
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS".to_owned(), None),
        "1.2.840.10045.2.1" => {
            let curve = expect(params, OID)
                .and_then(|(c, _)| oid(c))
                .map_or("unknown curve", |c| curve_name(&c));
            (format!("EC {curve}"), None)
        }
        "1.3.101.112" => ("Ed25519".to_owned(), Some(256)),
        "1.3.101.113" => ("Ed448".to_owned(), Some(456)),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".to_owned(), None),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".to_owned(), None),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".to_owned(), None),
        other => (format!("unknown ({other})"), None),
    })
}

/// Describes a DER certificate; `None` if it is not one this reader
/// understands.
pub(crate) fn certificate(der: &[u8]) -> Option<CertificateInfo> {
    let (certificate, _) = expect(der, SEQUENCE)?;
    let (_, tbs_contents, rest) = element(certificate)?;
    let tbs_der = &certificate[..certificate.len() - rest.len()];
    let (signature_algorithm, rest) = expect(rest, SEQUENCE)?;
    let (signature_bits, _) = expect(rest, BIT_STRING)?;
    let (signature_oid, _) = expect(signature_algorithm, OID)?;
    let signature_oid = oid(signature_oid)?;
    let mut tbs = tbs_contents;
    // [0] EXPLICIT version, optional.
    if let Some((0xa0, _, rest)) = element(tbs) {
        tbs = rest;
    }
    let (serial, tbs) = expect(tbs, INTEGER)?;
    let (_, tbs) = expect(tbs, SEQUENCE)?;
    let (issuer, tbs) = expect(tbs, SEQUENCE)?;
    let (validity, tbs) = expect(tbs, SEQUENCE)?;
    let (subject, tbs) = expect(tbs, SEQUENCE)?;
    let (spki, _) = expect(tbs, SEQUENCE)?;
    let (spki_algorithm, spki_rest) = expect(spki, SEQUENCE)?;
    let (spki_bits, _) = expect(spki_rest, BIT_STRING)?;
    let (before_tag, before, validity) = element(validity)?;
    let (after_tag, after, _) = element(validity)?;
    let (key, bits) = public_key(spki).unwrap_or_else(|| ("unknown".to_owned(), None));
    let (name, judged_as) = if signature_oid == "1.2.840.113549.1.1.10" {
        pss_parameters(signature_algorithm)
    } else {
        signature_oid_name(&signature_oid)
    };
    Some(CertificateInfo {
        serial: crate::encoding::hex_encode(unsigned(serial)).to_string(),
        subject: name_of(subject)?,
        issuer: name_of(issuer)?,
        not_before: time(before_tag, before)?,
        not_after: time(after_tag, after)?,
        signature_algorithm: name.to_owned(),
        signature_oid,
        judged_as,
        public_key: key,
        public_key_bits: bits,
        tbs: tbs_der.to_vec(),
        signature_algorithm_id: signature_algorithm.to_vec(),
        signature: signature_bits.get(1..)?.to_vec(),
        spki_algorithm_id: spki_algorithm.to_vec(),
        spki_key: spki_bits.get(1..)?.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_rfc_4514() {
        let name: Vec<u8> = [
            // C=US
            &[
                0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, b'U', b'S',
            ][..],
            // O=A,B + 1.2.3.4=x (a multi-valued RDN; a type without a name)
            &[
                0x31, 0x16, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x03, b'A', b',', b'B',
                0x30, 0x08, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x0C, 0x01, b'x',
            ],
            // CN=INTEGER 5 (not a string)
            &[
                0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x02, 0x01, 0x05,
            ],
        ]
        .concat();
        assert_eq!(
            name_of(&name).as_deref(),
            Some("CN=#020105,O=A\\,B+1.2.3.4=#0C0178,C=US")
        );
    }

    #[test]
    fn oids_lengths_and_signatures() {
        assert_eq!(
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]).as_deref(),
            Some("1.2.840.113549.1.1.11")
        );
        assert_eq!(oid(&[0x2b, 0x65, 0x70]).as_deref(), Some("1.3.101.112"));
        // Long-form length.
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([7u8; 128]);
        assert_eq!(
            element(&long).map(|(t, c, r)| (t, c.len(), r.len())),
            Some((4, 128, 0))
        );
        assert!(element(&[0x04, 0x85, 1, 1, 1, 1, 1]).is_none());
        assert!(element(&[0x04, 0x05, 1]).is_none());
        // r = 1, s = 0x80 (with its sign byte).
        let sig = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80];
        let mut want = vec![0u8; 64];
        want[31] = 1;
        want[63] = 0x80;
        assert_eq!(ecdsa_signature(&sig, 32), Some(want));
        assert_eq!(
            time(0x17, b"261209120000Z").as_deref(),
            Some("2026-12-09T12:00:00Z")
        );
        assert_eq!(
            time(0x18, b"20501231235959Z").as_deref(),
            Some("2050-12-31T23:59:59Z")
        );
    }
}
