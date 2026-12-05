//! X25519MLKEM768 key exchange as in a TLS 1.3 handshake (RFC 10024), and
//! X-Wing as a general-purpose hybrid KEM.
//!
//! Run with `cargo run -p latticegate --features hybrid --example hybrid_key_exchange`.

use latticegate::{DecapsulationKey, EncapsulationKey, Error, KemAlgorithm};

fn main() -> Result<(), Error> {
    // --- TLS 1.3: X25519MLKEM768 -------------------------------------------
    let group = KemAlgorithm::X25519MlKem768;

    // Client: an ephemeral key share for this handshake (ClientHello).
    let client = DecapsulationKey::generate(group)?;
    let client_share = client.encapsulation_key().to_bytes(); // 1216 bytes

    // Server: validates the share (FIPS 203 §7.2; on failure TLS aborts with
    // illegal_parameter) and answers with its own share (ServerHello).
    let (server_share, server_secret) =
        EncapsulationKey::from_bytes(group, &client_share)?.encapsulate()?;

    // Client: processes the server share.
    let client_secret = client.decapsulate(&server_share)?;
    assert!(client_secret.ct_eq(&server_secret));
    // 64 bytes: the input to the TLS 1.3 key schedule, NOT a key.
    assert_eq!(client_secret.len(), 64);

    // --- Outside TLS: X-Wing (draft-pinned) --------------------------------
    let receiver = DecapsulationKey::generate(KemAlgorithm::XWing)?;
    let public_pem = receiver.encapsulation_key().to_public_key_pem()?;

    let sender_key = EncapsulationKey::from_public_key_pem(KemAlgorithm::XWing, &public_pem)?;
    let (ciphertext, sender_secret) = sender_key.encapsulate()?;
    let receiver_secret = receiver.decapsulate(&ciphertext)?;
    assert!(receiver_secret.ct_eq(&sender_secret));
    assert_eq!(receiver_secret.len(), 32); // a key; derive others with a KDF

    // The private key is a 32-byte seed; PKCS#8 holds it as the draft says.
    let _stored = receiver.to_pkcs8_pem()?;
    Ok(())
}
