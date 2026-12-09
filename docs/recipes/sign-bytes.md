# Sign and verify bytes

**Use it when** you sign something that is not a login token: webhooks,
documents, release files, approvals. `mldsa.sign` signs any bytes (or a
string, encoded as UTF-8) with ML-DSA, hedged with fresh randomness. Give
every use of a key its own **context string** (at most 255 bytes, for
example `"my-app/webhook/v1"`): a signature made under one context verifies
under no other, so a webhook signature can never be replayed as, say, a
document approval. For tokens use [`jwt`](issue-and-verify.md) instead,
which uses the empty context that RFC 9964 requires.

## TypeScript

```ts
import { LatticegateError, mldsa } from "latticegate";

const CONTEXT = "my-app/webhook/v1";

// Sender, once: a key pair. Publish publicKey to receivers; keep privateKey (the 32-byte seed) secret.
const { publicKey, privateKey } = await mldsa.generateKeyPair("ML-DSA-65");

// Sender: sign exactly the bytes you send, with a timestamp so that receivers can refuse replays.
const body = JSON.stringify({ event: "order.paid", id: 42 });
const timestamp = String(Math.floor(Date.now() / 1000));
const signature = await mldsa.sign("ML-DSA-65", privateKey, `${timestamp}.${body}`, { context: CONTEXT });
const headers: Record<string, string> = {
  "webhook-timestamp": timestamp,
  "webhook-signature": Buffer.from(signature).toString("base64url"), // 3,309 bytes, about 4.4 KB as text
};

// Receiver: verify the raw body as received, before parsing it, with the same context.
async function receive(rawBody: string, received: Record<string, string | undefined>): Promise<unknown> {
  const sentAt = received["webhook-timestamp"] ?? "";
  if (!/^\d+$/.test(sentAt) || Math.abs(Date.now() / 1000 - Number(sentAt)) > 300) {
    throw new Error("missing or stale webhook-timestamp");
  }
  const sig = new Uint8Array(Buffer.from(received["webhook-signature"] ?? "", "base64url"));
  await mldsa.verify("ML-DSA-65", publicKey, `${sentAt}.${rawBody}`, sig, { context: CONTEXT }); // rejects unless valid
  return JSON.parse(rawBody);
}

console.log(await receive(body, headers));
try {
  await receive(body.replace("42", "43"), headers);
} catch (error) {
  if (!(error instanceof LatticegateError && error.code === "ERR_SIGNATURE_INVALID")) throw error;
  console.log("tampered body rejected:", error.code);
}
```

- `mldsa.verify` resolves to `true` or rejects with `ERR_SIGNATURE_INVALID`;
  it never resolves to `false`. `await` it; `if (mldsa.verify(...))` tests a
  Promise and is always true.
- Sign and verify the exact bytes that travel. Re-serializing parsed JSON
  changes whitespace and key order, and the signature no longer verifies.
- Private keys are 32-byte seeds. To store one as a JWK, use
  `jwk.fromKeyPair({ algorithm, privateKey, publicKey })`, and
  `jwk.toKeyPair(privateJwk)` to load it again. Expanded private keys from
  other libraries (4,032 bytes for ML-DSA-65) are refused.
- The receiver must get the sender's public key from configuration, never
  from the message.

## Rust

```rust
use latticegate::{SignatureAlgorithm, SigningKey};

fn main() -> Result<(), latticegate::Error> {
    let key = SigningKey::generate(SignatureAlgorithm::MlDsa65)?;
    let context = b"my-app/webhook/v1";
    let message = br#"1796485618.{"event":"order.paid","id":42}"#;

    let signature = key.sign(message, context)?;
    let public = key.verifying_key();
    public.verify(message, context, &signature)?;
    assert!(public.verify(message, b"", &signature).is_err()); // another context does not verify
    println!("{} bytes of signature", signature.len());
    Ok(())
}
```

```toml
latticegate = "0.1"
```

### Release files with SLH-DSA (Rust, feature `slh-dsa`)

For signatures that are made rarely and kept for years (releases,
firmware, documents), SLH-DSA (FIPS 205) rests on SHAKE256 alone rather
than on a lattice problem. Its signatures are large (7,856 bytes for
SLH-DSA-SHAKE-128s, 17,088 for -128f) and the "s" sets take about a second
to sign, so it is for detached signatures only: it has no JWT or JWK form.
Read [when SLH-DSA is the right choice, and when its size rules it
out](../decisions/0012-slh-dsa.md#4-when-slh-dsa-is-the-right-choice-and-when-its-size-rules-it-out).
It is in the Rust crate and the command line, not in the npm package
([parity](../parity.md)).

```rust
use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};

fn main() -> Result<(), latticegate::Error> {
    let algorithm = SignatureAlgorithm::SlhDsaShake128f;
    let key = SigningKey::generate(algorithm)?;
    let context = b"my-app/release/v1";
    let release = b"contents of my-app-1.0.tar.gz";

    let signature = key.sign(release, context)?;
    // Publish the public key as PEM (RFC 9909); keep the private key PEM secret.
    let public_pem = key.verifying_key().to_public_key_pem();

    // The verifier names the algorithm it expects and refuses any other.
    let public = VerifyingKey::from_public_key_pem(algorithm, &public_pem)?;
    public.verify(release, context, &signature)?;
    println!("{} bytes of SLH-DSA signature", signature.len());
    Ok(())
}
```

```toml
latticegate = { version = "0.1", features = ["slh-dsa"] }
```

## Command line

Detached signatures over files, streamed, so any size works:

```console
$ printf '{"event":"order.paid","id":42}' > body.json
$ latticegate sign --key issuer.jwk --context my-app/webhook/v1 --out body.sig body.json
Signed body.json (30 bytes) with ML-DSA-65: 3309 bytes of signature written to body.sig.
$ latticegate verify --key issuer.pub.jwk --context my-app/webhook/v1 --signature body.sig body.json
Valid ML-DSA-65 signature over body.json (30 bytes).
$ latticegate verify --key issuer.pub.jwk --signature body.sig body.json
error: the signature is NOT valid for body.json with this ML-DSA-65 key and the empty context
hint: the message, the key or the context string differs from what was signed
```

The last command exits with status 1: it left out the context.

With SLH-DSA (the prebuilt binaries include it), make a PEM key with
`latticegate keygen --alg SLH-DSA-SHAKE-128s --out release-signer.pem`
and sign and verify as above. The message is read into memory (up to
1 GiB), and an "s"-set signature takes about a second.

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| A valid-looking signature does not verify | [`ERR_SIGNATURE_INVALID`](../errors.md#err_signature_invalid) | Same bytes and same context on both sides; otherwise treat it as tampering. |
| `options: { ctx: "..." }` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | The option is `context`; a misspelt one is refused rather than read as "no context". |
| The context is the message itself | [`ERR_CONTEXT_TOO_LONG`](../errors.md#err_context_too_long) | A short fixed name; per-message data goes in the message. |
| An expanded private key from another library | [`ERR_INVALID_LENGTH`](../errors.md#err_invalid_length) | Use the 32-byte seed. |
| A public key of another parameter set | [`ERR_INVALID_LENGTH`](../errors.md#err_invalid_length) | Name the algorithm the key was made for. |
