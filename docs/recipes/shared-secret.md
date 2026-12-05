# Establish a shared secret

**Use it when** two parties must agree on a key in your own protocol:
end-to-end encryption, encrypting data for a recipient, a key per device.
ML-KEM (FIPS 203) does it in one message: the receiver publishes a public
key; the sender *encapsulates* to it and sends the ciphertext; both end up
with the same 32-byte secret. Derive keys from the secret with HKDF and
encrypt with an AEAD cipher such as AES-GCM.

**For traffic between browsers and your servers, do not build this.** Turn
on the hybrid key exchange `X25519MLKEM768` in TLS on your servers, load
balancers and CDN; current Chrome, Edge, Firefox and Safari already offer
it. The npm package has no hybrid KEMs; the Rust crate `latticegate` has
X25519MLKEM768 and X-Wing behind its `hybrid` feature.

## TypeScript

```ts
import { mlkem } from "latticegate";

// Receiver: a key pair. Publish publicKey; keep privateKey (the 64-byte seed) secret.
// Where the protocol allows, make a fresh pair per exchange.
const receiver = await mlkem.generateKeyPair("ML-KEM-768");

// Sender: encapsulate to the receiver's public key (it is checked first) and send the ciphertext.
const { ciphertext, sharedSecret } = await mlkem.encapsulate("ML-KEM-768", receiver.publicKey);

// Receiver: the same 32 bytes.
const received = await mlkem.decapsulate("ML-KEM-768", receiver.privateKey, ciphertext);

// Never use the shared secret itself as a key or a password. Derive keys with HKDF, bound to your
// protocol's name and to this exchange's ciphertext (hashed: WebCrypto limits info to 1,024 bytes).
async function messageKey(secret: Uint8Array, kemCiphertext: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", new Uint8Array(secret), "HKDF", false, ["deriveKey"]);
  const exchange = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(kemCiphertext)));
  const info = new Uint8Array([...new TextEncoder().encode("my-app/v1 message key"), ...exchange]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

const iv = crypto.getRandomValues(new Uint8Array(12));
const sealed = await crypto.subtle.encrypt(
  { name: "AES-GCM", iv },
  await messageKey(sharedSecret, ciphertext),
  new TextEncoder().encode("meet at noon"),
);
const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await messageKey(received, ciphertext), sealed);
console.log(new TextDecoder().decode(opened)); // "meet at noon"

// A modified ciphertext does not make decapsulate fail (implicit rejection): it yields an unrelated
// secret, and the AEAD check is what catches it.
const tampered = new Uint8Array(ciphertext);
tampered[0] = (tampered[0] ?? 0) ^ 1;
const wrong = await mlkem.decapsulate("ML-KEM-768", receiver.privateKey, tampered);
await crypto.subtle
  .decrypt({ name: "AES-GCM", iv }, await messageKey(wrong, tampered), sealed)
  .then(() => console.log("unexpected: decrypted"))
  .catch(() => console.log("tampered ciphertext: decryption fails"));

// Best effort: wipe secrets you no longer need.
sharedSecret.fill(0);
received.fill(0);
```

Sizes for ML-KEM-768: public key 1,184 bytes, ciphertext 1,088 bytes,
secret 32 bytes (`mlkem.sizes`). Use `"ML-KEM-1024"` for CNSA 2.0 and
`"ML-KEM-512"` only where size matters more than margin.

## Rust

```rust
use latticegate::{DecapsulationKey, EncapsulationKey, KemAlgorithm};

fn main() -> Result<(), latticegate::Error> {
    // Receiver: a key pair; publish the encapsulation key.
    let receiver = DecapsulationKey::generate(KemAlgorithm::MlKem768)?;
    let public = receiver.encapsulation_key().to_bytes();

    // Sender: validate the key (FIPS 203, Section 7.2), encapsulate, send the ciphertext.
    let key = EncapsulationKey::from_bytes(KemAlgorithm::MlKem768, &public)?;
    let (ciphertext, sender_secret) = key.encapsulate()?;

    // Receiver: the same 32 bytes. Derive keys from them with a KDF.
    let receiver_secret = receiver.decapsulate(&ciphertext)?;
    assert!(receiver_secret.ct_eq(&sender_secret));
    println!("{}-byte ciphertext, {}-byte secret", ciphertext.len(), receiver_secret.len());
    Ok(())
}
```

## Command line

For testing an integration; shared secrets go to owner-only files, never
to the terminal:

```console
$ latticegate keygen --alg ML-KEM-768 --out receiver.pem
Generated an ML-KEM-768 key pair (pem format).
  private key: receiver.pem (owner-only, mode 0600)   keep it secret
  public key:  receiver.pub.pem
Next: latticegate kem encapsulate --key receiver.pub.pem --ciphertext-out ct.bin --secret-out secret.bin
$ latticegate kem encapsulate --key receiver.pub.pem --ciphertext-out ct.bin --secret-out sender.secret
Encapsulated with ML-KEM-768: 1088-byte ciphertext to ct.bin, 32-byte shared secret to sender.secret.
$ latticegate kem decapsulate --key receiver.pem --ciphertext ct.bin --secret-out receiver.secret
Decapsulated with ML-KEM-768: 32-byte shared secret written to receiver.secret.
Decapsulation never reports a modified ciphertext (implicit rejection): compare the secrets, or use them, to find out.
$ cmp sender.secret receiver.secret && echo "same secret"
same secret
```

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| The other party's public key is refused | [`ERR_INVALID_PUBLIC_KEY`](../errors.md#err_invalid_public_key) | The key fails FIPS 203's check: ask for it again; pass the raw key bytes, not PEM or base64. |
| A key or ciphertext of the wrong size | [`ERR_INVALID_LENGTH`](../errors.md#err_invalid_length) | Use the same parameter set on both sides; private keys are the 64-byte seed. |
| `mlkem.generateKeyPair("X-Wing")` | [`ERR_ALGORITHM_NOT_ENABLED`](../errors.md#err_algorithm_not_enabled) | Hybrids are not in the npm package; use the Rust crate with `hybrid`, or TLS. |
| `mlkem.encapsulate("ML-DSA-65", ...)` | [`ERR_WRONG_ALGORITHM_KIND`](../errors.md#err_wrong_algorithm_kind) | ML-KEM names for `mlkem`, ML-DSA names for `mldsa`. |
| Both sides derive different keys | none: decapsulation never fails | The ciphertext was modified or a different key pair was used; the AEAD check reports it. |
