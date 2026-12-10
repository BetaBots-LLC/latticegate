/**
 * A latticegate {@link Signer} for AWS KMS: issue post-quantum access
 * tokens with an ML-DSA key held in AWS KMS (decision record 0019).
 *
 * ```ts
 * import { KMSClient } from "@aws-sdk/client-kms";
 * import { createIssuer } from "latticegate/issuer";
 * import { createAwsKmsSigner } from "latticegate-aws-kms";
 *
 * const signer = await createAwsKmsSigner({
 *   client: new KMSClient({}), // region, credentials, retries: yours, as for any AWS SDK client
 *   kmsKeyId: process.env.ISSUER_KMS_KEY_ID, // key ID, key ARN, alias name or alias ARN
 * });
 * const issuer = await createIssuer({ issuer: "https://id.example.com", audience: "orders-api", signer });
 * const token = await issuer.sign({ sub: "user-123" });
 * ```
 *
 * The signer reads the key's public key once (`GetPublicKey`), checks that
 * it is an ML-DSA signing key, and from then on signs with that key's ARN
 * (`Sign`, `MessageType: "RAW"`, `SigningAlgorithm: "ML_DSA_SHAKE_256"`),
 * so that an alias pointed elsewhere later does not change the key it
 * signs with. The issuer verifies every signature before it returns a
 * token. Experimental and unaudited; this package makes no claim about
 * AWS KMS beyond what AWS documents. It has not yet been exercised against
 * the real service (its tests run against a local stand-in): a mismatch
 * with what KMS signs would end in `ERR_SIGNER_SIGNATURE_INVALID` for every
 * token, not in an accepted token.
 *
 * @module
 */

import { GetPublicKeyCommand, type KMSClient, SignCommand } from "@aws-sdk/client-kms";
import { type ErrorCode, type JwsAlgorithm, jwk as jwks, LatticegateError, type PublicJwk } from "latticegate";
import type { Signer, SignerSignOptions } from "latticegate/issuer";

/** Options for {@link createAwsKmsSigner}. */
export interface AwsKmsSignerOptions {
  /**
   * The KMS client, made by you: its region, credentials, retries, timeouts
   * and endpoint are the AWS SDK's business and yours (`new KMSClient({})`
   * reads them from the environment).
   */
  readonly client: Pick<KMSClient, "send">;
  /**
   * The KMS key: a key ID, a key ARN, an alias name (`alias/...`) or an
   * alias ARN, as `GetPublicKey` takes it. The signer resolves it once and
   * signs with the key ARN it gets back.
   */
  readonly kmsKeyId: string;
  /**
   * The `kid` of the tokens and of the published key. Default: the key's
   * RFC 9964 thumbprint, as for a key made with `jwk.generate()`. The
   * key ARN is never put in tokens or in the JWK Set: it names your
   * account and region.
   */
  readonly kid?: string;
  /**
   * The RFC 9964 thumbprint (RFC 7638) of the public key the signer must
   * find, checked when it is made. Recommended in production: without it,
   * whatever key the client reaches at start-up (another endpoint from
   * `AWS_ENDPOINT_URL_KMS` or the shared config, another account) becomes
   * the key the issuer publishes. Take it once, from a trusted environment,
   * with `await jwk.thumbprint(signer.publicKey)`.
   */
  readonly expectedThumbprint?: string;
  /** How long reading the public key may take, in seconds. Default 5, at most 60. */
  readonly timeout?: number;
}

/** What {@link createAwsKmsSigner} returns: a {@link Signer} for `createIssuer`, and the key it signs with. */
export interface AwsKmsSigner extends Signer {
  /** The ARN of the KMS key the signer signs with, as `GetPublicKey` answered it: for your logs. */
  readonly keyArn: string;
}

/** The longest message AWS KMS signs whole with `MessageType: "RAW"`, in bytes (the `Sign` API reference). */
export const AWS_KMS_MAX_MESSAGE_LENGTH = 4096;

const KEY_SPECS: Readonly<Record<string, JwsAlgorithm>> = Object.freeze({
  ML_DSA_44: "ML-DSA-44",
  ML_DSA_65: "ML-DSA-65",
  ML_DSA_87: "ML-DSA-87",
});

/**
 * The DER prefix of an ML-DSA SubjectPublicKeyInfo with the public key's
 * length per parameter set: SEQUENCE { SEQUENCE { OID
 * 2.16.840.1.101.3.4.3.17, .18 or .19 } (parameters absent), BIT STRING
 * with no unused bits } (RFC 9881, Section 4; RFC 5280). DER has one
 * encoding of that structure, so the prefix and the length are the whole
 * check.
 */
const SPKI: Readonly<Record<JwsAlgorithm, { readonly prefix: string; readonly publicKeyLength: number }>> =
  Object.freeze({
    "ML-DSA-44": { prefix: "30820532300b06096086480165030403110382052100", publicKeyLength: 1312 },
    "ML-DSA-65": { prefix: "308207b2300b0609608648016503040312038207a100", publicKeyLength: 1952 },
    "ML-DSA-87": { prefix: "30820a32300b060960864801650304031303820a2100", publicKeyLength: 2592 },
  });

/** Service errors after which trying again does not help: the key, its state or the permissions must change. */
const REFUSED: Readonly<Record<string, string>> = Object.freeze({
  DisabledException: "the key is disabled: enable it, or switch the issuer to its successor",
  KMSInvalidStateException:
    "the key's state does not allow it (pending deletion, or unavailable): cancel the deletion, or switch the issuer to its successor",
  NotFoundException: "there is no such key in this account and region: check kmsKeyId and the client's region",
  InvalidArnException: "the key ARN is not valid: check kmsKeyId",
  AccessDeniedException:
    "this service may not use the key: allow kms:GetPublicKey and kms:Sign on its key ARN for this service's role",
  InvalidKeyUsageException: "the key is not an ML-DSA signing key (KeyUsage SIGN_VERIFY, key spec ML_DSA_65)",
  UnsupportedOperationException: "the key does not support this operation: use an ML-DSA signing key",
  InvalidGrantTokenException: "a grant token is not valid: check the grants on the key",
  ValidationException: "the request was not valid for this key",
  UnrecognizedClientException: "the access key is not recognized: check the client's credentials",
  InvalidSignatureException: "the request signature was refused: check the client's credentials and clock",
  IncompleteSignatureException: "the request signature is incomplete: check the client's credentials",
  MissingAuthenticationTokenException: "the request carried no credentials: give the client credentials",
});

/** What to say about errors after which a later attempt may succeed, where there is more to say than "try again". */
const UNAVAILABLE: Readonly<Record<string, string>> = Object.freeze({
  CredentialsProviderError:
    "the client found no credentials now (a metadata service or STS that did not answer, or none configured)",
});

/** A key ARN, a key ID (or multi-Region key ID): the forms whose answer can be compared with the identifier. */
const KEY_ARN = /^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key\/[A-Za-z0-9-]+$/;
const KEY_ID = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$/;

/**
 * Makes a {@link Signer} for an ML-DSA key in AWS KMS. Reads the key's
 * public key once (`GetPublicKey`) and checks it: an asymmetric signing key
 * (`KeyUsage: SIGN_VERIFY`) with key spec `ML_DSA_44`, `ML_DSA_65` or
 * `ML_DSA_87`, signing algorithm `ML_DSA_SHAKE_256`, and a public key that
 * is a SubjectPublicKeyInfo of that parameter set. Rejects with
 * `ERR_CONFIGURATION` for a key that is not one, `ERR_SIGNER_REFUSED` when
 * KMS refuses (no such key, disabled, no permission) and
 * `ERR_SIGNER_UNAVAILABLE` when it does not answer.
 */
export async function createAwsKmsSigner(options: AwsKmsSignerOptions): Promise<AwsKmsSigner> {
  if (typeof options !== "object" || options === null) {
    configuration("createAwsKmsSigner needs { client, kmsKeyId }");
  }
  const known = new Set(["client", "kmsKeyId", "kid", "expectedThumbprint", "timeout"]);
  for (const name of Object.keys(options)) {
    if (!known.has(name)) {
      configuration(
        `createAwsKmsSigner has no option ${JSON.stringify(name.slice(0, 64))}; its options are client, kmsKeyId, kid, expectedThumbprint and timeout` +
          (name === "keyId" ? " (the KMS key is kmsKeyId; the kid of the tokens is kid)" : ""),
      );
    }
  }
  const { client, kmsKeyId, kid, expectedThumbprint, timeout = 5 } = options;
  if (typeof client !== "object" || client === null || typeof client.send !== "function") {
    configuration("options.client must be a KMSClient from @aws-sdk/client-kms: new KMSClient({ region })");
  }
  if (typeof kmsKeyId !== "string" || kmsKeyId === "" || kmsKeyId.length > 2048) {
    configuration(
      "options.kmsKeyId must be the KMS key: a key ID, a key ARN, an alias name (alias/...) or an alias ARN, at most 2048 characters",
    );
  }
  if (kid !== undefined && (typeof kid !== "string" || kid === "")) {
    configuration("options.kid must be a non-empty string, or absent for the key's thumbprint");
  }
  if (
    expectedThumbprint !== undefined &&
    (typeof expectedThumbprint !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(expectedThumbprint))
  ) {
    configuration(
      "options.expectedThumbprint must be the key's RFC 9964 thumbprint, 43 base64url characters, as jwk.thumbprint(signer.publicKey) gives it",
    );
  }
  if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0 || timeout > 60) {
    configuration("options.timeout must be seconds, more than 0 and at most 60 (default 5)");
  }
  let answer: Awaited<ReturnType<typeof getPublicKey>>;
  try {
    answer = await getPublicKey(client, kmsKeyId, AbortSignal.timeout(timeout * 1000));
  } catch (error) {
    const failure = serviceError("GetPublicKey", error);
    throw new LatticegateError(failure.code, `${failure.what}; the signer was not made`, failure.kind);
  }
  const {
    KeyId: keyArn,
    KeySpec: keySpec,
    KeyUsage: keyUsage,
    PublicKey: spki,
    SigningAlgorithms: algorithms,
  } = answer;
  if (keyUsage !== "SIGN_VERIFY") {
    configuration(
      `the KMS key's usage is ${shown(keyUsage)}, not SIGN_VERIFY; make an asymmetric signing key with key spec ML_DSA_65 ` +
        "(aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY)",
    );
  }
  const algorithm = typeof keySpec === "string" ? KEY_SPECS[keySpec] : undefined;
  if (algorithm === undefined) {
    configuration(
      `the KMS key's spec is ${shown(keySpec)}; latticegate signs with ML-DSA only: make a key with key spec ML_DSA_44, ML_DSA_65 or ML_DSA_87`,
    );
  }
  if (!Array.isArray(algorithms) || !algorithms.includes("ML_DSA_SHAKE_256")) {
    configuration("the KMS key does not offer the signing algorithm ML_DSA_SHAKE_256; use an ML-DSA signing key");
  }
  if (typeof keyArn !== "string" || !keyArn.startsWith("arn:")) {
    configuration("KMS answered GetPublicKey without the key's ARN; check the client's endpoint");
  }
  // A key ARN or a key ID names one key: the answer must be for it. (An alias can name any key; pin it
  // with expectedThumbprint.)
  if (
    (KEY_ARN.test(kmsKeyId) && keyArn !== kmsKeyId) ||
    (KEY_ID.test(kmsKeyId) && !keyArn.endsWith(`:key/${kmsKeyId}`))
  ) {
    configuration(
      "KMS answered GetPublicKey for another key than kmsKeyId names: the client reaches another service, account or " +
        "Region than intended (check AWS_ENDPOINT_URL_KMS, the shared config's endpoint_url and the Region); the signer was not made",
    );
  }
  const publicKey = publicKeyOf(algorithm, spki);
  const pub = base64url(publicKey);
  if (expectedThumbprint !== undefined) {
    const found = await jwks.thumbprint({ kty: "AKP", alg: algorithm, pub });
    if (found !== expectedThumbprint) {
      configuration(
        `the public key KMS answered has the thumbprint ${found}, not expectedThumbprint ${expectedThumbprint}: the client ` +
          "reaches another key, account or service than intended (check kmsKeyId, AWS_ENDPOINT_URL_KMS, the shared config's " +
          "endpoint_url and the Region), or the key was replaced; the signer was not made",
      );
    }
  }
  const jwk: PublicJwk = Object.freeze({
    kty: "AKP",
    alg: algorithm,
    ...(kid === undefined ? {} : { kid }),
    pub,
  });
  const sign = async (message: Uint8Array, { signal }: SignerSignOptions): Promise<Uint8Array> => {
    let signed: Awaited<ReturnType<typeof signMessage>>;
    try {
      signed = await signMessage(client, keyArn, message, signal);
    } catch (error) {
      const failure = serviceError("Sign", error);
      throw new LatticegateError(failure.code, failure.what, failure.kind);
    }
    if (signed.KeyId !== keyArn) {
      throw invalid(
        "KMS answered for another key than the one read at start-up (was the alias pointed at another key, or the endpoint changed?)",
      );
    }
    if (signed.SigningAlgorithm !== "ML_DSA_SHAKE_256") {
      throw invalid(`KMS answered with the signing algorithm ${shown(signed.SigningAlgorithm)}, not ML_DSA_SHAKE_256`);
    }
    if (!(signed.Signature instanceof Uint8Array)) throw invalid("KMS answered without a signature");
    return signed.Signature;
  };
  return Object.freeze({
    algorithm,
    publicKey: jwk,
    maxMessageLength: AWS_KMS_MAX_MESSAGE_LENGTH,
    keyArn,
    sign,
  });
}

function getPublicKey(client: Pick<KMSClient, "send">, keyId: string, abortSignal: AbortSignal) {
  return client.send(new GetPublicKeyCommand({ KeyId: keyId }), { abortSignal });
}

function signMessage(client: Pick<KMSClient, "send">, keyArn: string, message: Uint8Array, abortSignal: AbortSignal) {
  return client.send(
    new SignCommand({ KeyId: keyArn, Message: message, MessageType: "RAW", SigningAlgorithm: "ML_DSA_SHAKE_256" }),
    { abortSignal },
  );
}

/** The raw public key of an ML-DSA SubjectPublicKeyInfo of `algorithm`. */
function publicKeyOf(algorithm: JwsAlgorithm, spki: unknown): Uint8Array {
  const { prefix, publicKeyLength } = SPKI[algorithm];
  const prefixLength = prefix.length / 2;
  if (
    !(spki instanceof Uint8Array) ||
    spki.length !== prefixLength + publicKeyLength ||
    hex(spki.subarray(0, prefixLength)) !== prefix
  ) {
    return configuration(
      `KMS answered a public key that is not an ${algorithm} SubjectPublicKeyInfo (RFC 9881), although the key spec says ${algorithm}; ` +
        "check the client's endpoint, and report it if it is AWS KMS",
    );
  }
  return spki.slice(prefixLength);
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** Base64url without padding (RFC 4648, Section 5), as JWKs carry keys. */
function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * A failed KMS call: the issuer's code for it and what happened, with the service's error code and what to
 * do, never the request's details (no ARN, account, request ID or message). The same table as the Rust
 * signer's (decision record 0019): the codes in REFUSED are ERR_SIGNER_REFUSED, everything else is
 * ERR_SIGNER_UNAVAILABLE.
 */
function serviceError(
  operation: string,
  error: unknown,
): { code: ErrorCode; what: string; kind: "configuration" | "unavailable" } {
  let name = "an unnamed error";
  let status: unknown;
  try {
    name = shownName(error instanceof Error ? error.name : typeof error);
    status = (error as { $metadata?: { httpStatusCode?: unknown } } | undefined)?.$metadata?.httpStatusCode;
  } catch {
    // An error that cannot be read is still a failure of the call.
  }
  const reported = `AWS KMS ${operation} failed with ${name}${typeof status === "number" ? ` (HTTP ${status})` : ""}`;
  const advice = REFUSED[name];
  if (advice !== undefined)
    return { code: "ERR_SIGNER_REFUSED", what: `${reported}: ${advice}`, kind: "configuration" };
  const detail = UNAVAILABLE[name];
  return {
    code: "ERR_SIGNER_UNAVAILABLE",
    what:
      `${reported}${detail === undefined ? "" : `: ${detail}`}; try again later, and if it persists check the KMS ` +
      "service health, its request quotas and the client's credentials, retries and timeouts",
    kind: "unavailable",
  };
}

function invalid(what: string): LatticegateError {
  return new LatticegateError(
    "ERR_SIGNER_SIGNATURE_INVALID",
    `${what}: check kmsKeyId and the client's Region and endpoint, and restart the issuer after changing the key`,
    "configuration",
  );
}

function configuration(message: string): never {
  throw new LatticegateError("ERR_CONFIGURATION", message, "configuration");
}

/** An error's name as it may appear in a message: letters, digits and a few signs, at most 64 characters. */
function shownName(name: unknown): string {
  return typeof name === "string" && /^[A-Za-z0-9_.:-]{1,64}$/.test(name) ? name : "an unnamed error";
}

function shown(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(value.replace(/[^\x20-\x7e]/g, "?").slice(0, 64));
  if (value === undefined) return "absent";
  return `a ${value === null ? "null" : typeof value}`;
}
