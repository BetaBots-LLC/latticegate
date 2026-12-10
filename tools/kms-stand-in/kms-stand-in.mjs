#!/usr/bin/env node
// A local stand-in for AWS KMS, for the tests of the AWS KMS signers
// (decision record 0019): a loopback HTTP server that speaks the protocol
// the AWS SDK clients use for KMS (AWS JSON 1.1: POST /, X-Amz-Target
// TrentService.GetPublicKey and TrentService.Sign, base64 blobs, errors as
// {"__type", "message"}), so that the real SDK clients run against it with
// an endpoint override and dummy static credentials. It signs with this
// repository's first-party ML-DSA (the npm package forced to its
// WebAssembly build, which is the Rust core) and encodes public keys as
// SubjectPublicKeyInfo with Node.js's own WebCrypto (OpenSSL), so that the
// signers' parsers are checked against an encoder that is not theirs.
//
// Never a security boundary and never for production: it checks the shape
// of a request (a SigV4 Authorization header, the key, the message type, the
// algorithm, 1 to 4096 bytes of message) but not the signature of the
// request, and it holds its keys in memory.
//
//   node tools/kms-stand-in/kms-stand-in.mjs     prints one JSON line, then serves until stdin closes:
//     {"endpoint":"http://127.0.0.1:PORT","region":"us-east-1","account":"111122223333",
//      "thumbprints":{"alias/latticegate-44":"...", ...}}   (the honest keys' RFC 9964 thumbprints)
//
// Needs the built npm package (pnpm --filter latticegate build). Each key
// is named by an alias, and the alias decides how it behaves:
//
//   alias/latticegate-44, -65, -87   honest ML_DSA_44, _65 and _87 keys
//   alias/wrong-signature            signs other bytes
//   alias/other-key                  signs with another key of its parameter set
//   alias/truncated, alias/over-long a signature one byte short, or one byte long
//   alias/wrong-algorithm            answers SigningAlgorithm ECDSA_SHA_256
//   alias/other-arn                  answers with the ARN of another key
//   alias/changes-key                after the first GetPublicKey, signs with a new key under the same ARN
//   alias/repointed                  names one key for GetPublicKey and another afterwards (UpdateAlias)
//   alias/disabled-later             GetPublicKey answers; Sign is DisabledException
//   alias/pending-deletion-later     Sign is KMSInvalidStateException
//   alias/access-denied-later        Sign is AccessDeniedException
//   alias/throttled                  Sign is ThrottlingException
//   alias/internal-error             Sign is KMSInternalException (HTTP 500)
//   alias/slow                       Sign answers after 3 seconds
//   alias/disabled                   GetPublicKey is DisabledException
//   alias/ecc                        an ECC_NIST_P256 signing key
//   alias/spec-mismatch              KeySpec ML_DSA_44 with an ML-DSA-65 public key
//   alias/encrypt                    an ML_DSA_65 key spec with KeyUsage ENCRYPT_DECRYPT
//   key 00000000-0000-4000-8000-000000000000 (its key ID or key ARN): answers for alias/latticegate-65's key,
//                                    as an endpoint that reaches another account or service would
//
// Anything else is NotFoundException. A key is also found by its key ID or
// ARN. GET /requests answers the requests seen so far (operation, KeyId,
// MessageType, SigningAlgorithm, message length), without the messages.

import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const { init, jwk, mldsa } = await import(pathToFileURL(join(root, "packages", "latticegate", "dist", "node.js")).href);
// The first-party implementation: the Rust core in WebAssembly, never the runtime's.
init({ crypto: "wasm" });

const REGION = "us-east-1";
const ACCOUNT = "111122223333";
const MAX_MESSAGE = 4096;
const SPECS = { ML_DSA_44: "ML-DSA-44", ML_DSA_65: "ML-DSA-65", ML_DSA_87: "ML-DSA-87" };

/** An ML-DSA key: the pair, its ARN and its SubjectPublicKeyInfo as Node.js's WebCrypto writes it. */
async function mlDsaKey(spec) {
  const algorithm = SPECS[spec];
  const pair = await mldsa.generateKeyPair(algorithm);
  const imported = await crypto.subtle.importKey("raw-public", pair.publicKey, { name: algorithm }, true, ["verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", imported));
  const id = randomUUID();
  return { spec, algorithm, pair, spki, id, arn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`, usage: "SIGN_VERIFY" };
}

async function eccKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const id = randomUUID();
  return { spec: "ECC_NIST_P256", spki, id, arn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`, usage: "SIGN_VERIFY" };
}

const keys = new Map();
async function add(alias, behaviour, key) {
  const entry = { alias, behaviour, key, publicKeyReads: 0 };
  keys.set(`alias/${alias}`, entry);
  keys.set(key.id, entry);
  keys.set(key.arn, entry);
  keys.set(`arn:aws:kms:${REGION}:${ACCOUNT}:alias/${alias}`, entry);
  return entry;
}

for (const [alias, spec] of [
  ["latticegate-44", "ML_DSA_44"],
  ["latticegate-65", "ML_DSA_65"],
  ["latticegate-87", "ML_DSA_87"],
]) {
  await add(alias, "honest", await mlDsaKey(spec));
}
for (const behaviour of [
  "wrong-signature",
  "other-key",
  "truncated",
  "over-long",
  "wrong-algorithm",
  "other-arn",
  "changes-key",
  "repointed",
  "disabled-later",
  "pending-deletion-later",
  "access-denied-later",
  "throttled",
  "internal-error",
  "slow",
  "disabled",
]) {
  const entry = await add(behaviour, behaviour, await mlDsaKey("ML_DSA_65"));
  entry.other = await mlDsaKey("ML_DSA_65");
  if (behaviour === "repointed" || behaviour === "other-arn") keys.set(entry.other.arn, { ...entry, key: entry.other });
}
await add("ecc", "honest", await eccKey());
const mismatch = await mlDsaKey("ML_DSA_65");
await add("spec-mismatch", "honest", { ...mismatch, spec: "ML_DSA_44" });
await add("encrypt", "honest", { ...(await mlDsaKey("ML_DSA_65")), usage: "ENCRYPT_DECRYPT" });

// A key ARN and key ID whose answer names another key.
const REDIRECTED_ID = "00000000-0000-4000-8000-000000000000";
const redirected = { ...keys.get("alias/latticegate-65"), alias: "redirected", publicKeyReads: 0 };
keys.set(REDIRECTED_ID, redirected);
keys.set(`arn:aws:kms:${REGION}:${ACCOUNT}:key/${REDIRECTED_ID}`, redirected);

const requests = [];

class KmsError extends Error {
  constructor(type, message, status = 400) {
    super(message);
    this.type = type;
    this.status = status;
  }
}

function lookup(keyId) {
  if (typeof keyId !== "string" || keyId.length === 0 || keyId.length > 2048) {
    throw new KmsError("ValidationException", "1 validation error detected: Value at 'keyId' failed to satisfy constraint");
  }
  const entry = keys.get(keyId);
  if (entry === undefined) throw new KmsError("NotFoundException", `Alias or key ${keyId} is not found.`);
  return entry;
}

function blob(value, name) {
  if (typeof value !== "string") throw new KmsError("ValidationException", `1 validation error detected: '${name}' is required`);
  return new Uint8Array(Buffer.from(value, "base64"));
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function getPublicKey(body) {
  const entry = lookup(body.KeyId);
  entry.publicKeyReads++;
  if (entry.behaviour === "disabled") throw new KmsError("DisabledException", `${entry.key.arn} is disabled.`);
  // A repointed alias names its first key for the first read only (UpdateAlias came afterwards).
  const key = entry.behaviour === "repointed" && entry.publicKeyReads > 1 && body.KeyId.includes("alias/") ? entry.other : entry.key;
  const answer = {
    KeyId: key.arn,
    KeySpec: key.spec,
    CustomerMasterKeySpec: key.spec,
    KeyUsage: key.usage,
    PublicKey: b64(key.spki),
  };
  if (key.usage === "SIGN_VERIFY") {
    answer.SigningAlgorithms = key.spec === "ECC_NIST_P256" ? ["ECDSA_SHA_256"] : ["ML_DSA_SHAKE_256"];
  } else {
    answer.EncryptionAlgorithms = ["SYMMETRIC_DEFAULT"];
  }
  return answer;
}

async function sign(body) {
  const entry = lookup(body.KeyId);
  // A repointed alias now names the other key; its ARNs still name each key.
  const key = entry.behaviour === "repointed" && String(body.KeyId).includes("alias/") ? entry.other : entry.key;
  const message = blob(body.Message, "message");
  if (message.length < 1 || message.length > MAX_MESSAGE) {
    throw new KmsError(
      "ValidationException",
      `1 validation error detected: Value at 'message' failed to satisfy constraint: Member must have length less than or equal to ${MAX_MESSAGE}`,
    );
  }
  if (key.usage !== "SIGN_VERIFY") throw new KmsError("InvalidKeyUsageException", "KeyUsage ENCRYPT_DECRYPT is not compatible with Sign.");
  if (body.SigningAlgorithm !== "ML_DSA_SHAKE_256" || key.algorithm === undefined) {
    throw new KmsError("InvalidKeyUsageException", `The signing algorithm ${body.SigningAlgorithm} is not valid for ${key.spec}.`);
  }
  const type = body.MessageType ?? "RAW";
  if (type !== "RAW") throw new KmsError("ValidationException", `MessageType ${type} is not served by this stand-in.`);
  const signWith = (pair, bytes) => mldsa.sign(key.algorithm, pair.privateKey, bytes);
  let signature;
  let keyArn = key.arn;
  let algorithm = "ML_DSA_SHAKE_256";
  switch (entry.behaviour) {
    case "honest":
    case "repointed":
      signature = await signWith(key.pair, message);
      break;
    case "wrong-signature":
      signature = await signWith(key.pair, new TextEncoder().encode("other bytes"));
      break;
    case "other-key":
      signature = await signWith(entry.other.pair, message);
      break;
    case "truncated":
      signature = (await signWith(key.pair, message)).subarray(1);
      break;
    case "over-long":
      signature = new Uint8Array([...(await signWith(key.pair, message)), 0]);
      break;
    case "wrong-algorithm":
      signature = await signWith(key.pair, message);
      algorithm = "ECDSA_SHA_256";
      break;
    case "other-arn":
      signature = await signWith(entry.other.pair, message);
      keyArn = entry.other.arn;
      break;
    case "changes-key":
      signature = await signWith(entry.publicKeyReads > 0 ? entry.other.pair : key.pair, message);
      break;
    case "disabled-later":
      throw new KmsError("DisabledException", `${key.arn} is disabled.`);
    case "pending-deletion-later":
      throw new KmsError("KMSInvalidStateException", `${key.arn} is pending deletion.`);
    case "access-denied-later":
      throw new KmsError("AccessDeniedException", "User is not authorized to perform: kms:Sign on this resource");
    case "throttled":
      throw new KmsError("ThrottlingException", "Rate exceeded");
    case "internal-error":
      throw new KmsError("KMSInternalException", "An internal error occurred.", 500);
    case "slow":
      await sleep(3000);
      signature = await signWith(key.pair, message);
      break;
    default:
      throw new KmsError("KMSInternalException", `no behaviour ${entry.behaviour}`, 500);
  }
  return { KeyId: keyArn, Signature: b64(signature), SigningAlgorithm: algorithm };
}

const OPERATIONS = { "TrentService.GetPublicKey": getPublicKey, "TrentService.Sign": sign };

function respond(response, status, body, extra = {}) {
  const text = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/x-amz-json-1.1",
    "content-length": Buffer.byteLength(text),
    "x-amzn-requestid": randomUUID(),
    ...extra,
  });
  response.end(text);
}

const server = createServer(async (request, response) => {
  if (request.method === "GET" && request.url === "/requests") {
    respond(response, 200, requests);
    return;
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 1 << 20) {
      respond(response, 413, { __type: "ValidationException", message: "request too large" });
      return;
    }
    chunks.push(chunk);
  }
  try {
    if (request.method !== "POST" || request.url !== "/") throw new KmsError("UnknownOperationException", "POST / only");
    const authorization = request.headers.authorization ?? "";
    if (!authorization.startsWith("AWS4-HMAC-SHA256 Credential=") || request.headers["x-amz-date"] === undefined) {
      throw new KmsError("MissingAuthenticationTokenException", "Missing Authentication Token");
    }
    if (request.headers["content-type"] !== "application/x-amz-json-1.1") {
      throw new KmsError("UnknownOperationException", "content-type must be application/x-amz-json-1.1");
    }
    const target = request.headers["x-amz-target"];
    const operation = OPERATIONS[target];
    if (operation === undefined) throw new KmsError("UnknownOperationException", `${target} is not served`);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    requests.push({
      operation: target.slice("TrentService.".length),
      keyId: body.KeyId,
      messageType: body.MessageType,
      signingAlgorithm: body.SigningAlgorithm,
      messageLength: typeof body.Message === "string" ? Buffer.from(body.Message, "base64").length : undefined,
    });
    respond(response, 200, await operation(body));
  } catch (error) {
    if (error instanceof KmsError) {
      respond(response, error.status, { __type: error.type, message: error.message }, { "x-amzn-errortype": `${error.type}:` });
    } else {
      respond(response, 500, { __type: "KMSInternalException", message: String(error?.message ?? error) });
    }
  }
});

const thumbprints = {};
for (const size of ["44", "65", "87"]) {
  const { key } = keys.get(`alias/latticegate-${size}`);
  thumbprints[`alias/latticegate-${size}`] = await jwk.thumbprint(await jwk.fromPublicKey(key.algorithm, key.pair.publicKey));
}

server.keepAliveTimeout = 1000;
server.listen(0, "127.0.0.1", () => {
  const { port } = server.address();
  const ready = { endpoint: `http://127.0.0.1:${port}`, region: REGION, account: ACCOUNT, thumbprints };
  process.stdout.write(`${JSON.stringify(ready)}\n`);
});

// Ends with whoever started it: when its standard input closes, or on a signal.
const stop = () => {
  server.closeAllConnections?.();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 500).unref();
};
process.stdin.on("end", stop);
process.stdin.on("error", stop);
process.stdin.resume();
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
