// createAwsKmsSigner against the local stand-in for AWS KMS
// (tools/kms-stand-in), with the real AWS SDK client: tokens that verify,
// the key read once and signed with by its ARN, every misbehaviour of the
// service ending in a typed error and no token, the size limit of a RAW
// message, and the checks made when the signer is created. The same cases
// as signers/aws-kms/tests/stand_in.rs.

import { createServer } from "node:net";
import { KMSClient } from "@aws-sdk/client-kms";
import { jwk, jwt, LatticegateError } from "latticegate";
import { createIssuer, type Issuer } from "latticegate/issuer";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AWS_KMS_MAX_MESSAGE_LENGTH, createAwsKmsSigner } from "../dist/index.js";
import { type StandIn, startStandIn } from "./stand-in.js";

const ISSUER = "https://id.example.com";
const AUDIENCE = "orders-api";

let standIn: StandIn;
beforeAll(async () => {
  standIn = await startStandIn();
});
afterAll(() => standIn?.stop());

async function rejects(promise: Promise<unknown>, code: string): Promise<LatticegateError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught, `expected ${code}`).toBeInstanceOf(LatticegateError);
  const error = caught as LatticegateError;
  expect(error.code, error.message).toBe(code);
  // Never the request's details: no key ARN, no account.
  expect(error.message).not.toContain("arn:aws");
  expect(error.message).not.toContain(standIn.account);
  return error;
}

async function issuerFor(alias: string, more: { signerTimeout?: number; maxAttempts?: number } = {}): Promise<Issuer> {
  const signer = await createAwsKmsSigner({
    client: standIn.client(more.maxAttempts === undefined ? {} : { maxAttempts: more.maxAttempts }),
    kmsKeyId: `alias/${alias}`,
  });
  return createIssuer({
    issuer: ISSUER,
    audience: AUDIENCE,
    signer,
    ...(more.signerTimeout === undefined ? {} : { signerTimeout: more.signerTimeout }),
  });
}

describe("createAwsKmsSigner with the KMS stand-in", () => {
  it("issues tokens that verify, signing the signing input RAW with ML_DSA_SHAKE_256 by the key's ARN", async () => {
    for (const [alias, algorithm] of [
      ["latticegate-44", "ML-DSA-44"],
      ["latticegate-65", "ML-DSA-65"],
      ["latticegate-87", "ML-DSA-87"],
    ] as const) {
      const signer = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: `alias/${alias}` });
      expect(signer.algorithm).toBe(algorithm);
      expect(signer.maxMessageLength).toBe(AWS_KMS_MAX_MESSAGE_LENGTH);
      expect(signer.keyArn).toMatch(new RegExp(`^arn:aws:kms:${standIn.region}:${standIn.account}:key/`));
      expect(signer.publicKey).toEqual({ kty: "AKP", alg: algorithm, pub: expect.any(String) });
      const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, signer });
      const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
      const { claims, keyId } = await jwt.verify(token, await issuer.jwks(), {
        algorithms: [algorithm],
        issuer: ISSUER,
        audience: AUDIENCE,
        typ: "at+jwt",
      });
      expect(claims.sub).toBe("user-123");
      expect(keyId).toBe(issuer.keyId);
      const sign = (await standIn.requests()).filter((r) => r.operation === "Sign").at(-1);
      expect(sign).toEqual({
        operation: "Sign",
        keyId: signer.keyArn,
        messageType: "RAW",
        signingAlgorithm: "ML_DSA_SHAKE_256",
        messageLength: token.lastIndexOf("."),
      });
    }
  });

  it("takes a kid for the tokens and the published key", async () => {
    const signer = await createAwsKmsSigner({
      client: standIn.client(),
      kmsKeyId: "alias/latticegate-65",
      kid: "kms-1",
    });
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, signer });
    expect(issuer.keyId).toBe("kms-1");
    expect((await issuer.jwks()).keys[0]?.kid).toBe("kms-1");
  });

  it("keeps signing with the key it read when the alias is pointed at another key", async () => {
    const issuer = await issuerFor("repointed");
    const token = await issuer.sign({ sub: "u" });
    await jwt.verify(token, await issuer.jwks(), { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE });
  });

  it("refuses every wrong answer of the service, with no token", async () => {
    for (const alias of ["wrong-signature", "other-key", "truncated", "over-long", "changes-key"]) {
      const error = await rejects((await issuerFor(alias)).sign({ sub: "u" }), "ERR_SIGNER_SIGNATURE_INVALID");
      expect(error.kind).toBe("configuration");
    }
    const algorithm = await rejects(
      (await issuerFor("wrong-algorithm")).sign({ sub: "u" }),
      "ERR_SIGNER_SIGNATURE_INVALID",
    );
    expect(algorithm.message).toContain("ECDSA_SHA_256");
    const otherKey = await rejects((await issuerFor("other-arn")).sign({ sub: "u" }), "ERR_SIGNER_SIGNATURE_INVALID");
    expect(otherKey.message).toContain("another key than the one read at start-up");
  });

  it("maps the service's refusals to ERR_SIGNER_REFUSED and its outages to ERR_SIGNER_UNAVAILABLE", async () => {
    for (const [alias, name] of [
      ["disabled-later", "DisabledException"],
      ["pending-deletion-later", "KMSInvalidStateException"],
      ["access-denied-later", "AccessDeniedException"],
    ] as const) {
      const error = await rejects((await issuerFor(alias)).sign({ sub: "u" }), "ERR_SIGNER_REFUSED");
      expect(error.message).toContain(`AWS KMS Sign failed with ${name} (HTTP 400)`);
      expect(error.kind).toBe("configuration");
    }
    for (const [alias, name] of [
      ["throttled", "ThrottlingException"],
      ["internal-error", "KMSInternalException"],
    ] as const) {
      const error = await rejects(
        (await issuerFor(alias, { maxAttempts: 1 })).sign({ sub: "u" }),
        "ERR_SIGNER_UNAVAILABLE",
      );
      expect(error.message).toContain(`AWS KMS Sign failed with ${name}`);
      expect(error.kind).toBe("unavailable");
    }
  });

  it("gives up on a slow answer at signerTimeout", async () => {
    const issuer = await issuerFor("slow", { signerTimeout: 0.5 });
    const started = Date.now();
    const error = await rejects(issuer.sign({ sub: "u" }), "ERR_SIGNER_UNAVAILABLE");
    expect(error.message).toContain("no answer within 0.5 s");
    expect(Date.now() - started).toBeLessThan(2500);
  });

  it("refuses a signing input over 4096 bytes before sending it, as KMS would refuse it", async () => {
    const signer = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/latticegate-65" });
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, signer });
    const before = (await standIn.requests()).length;
    // The token would be about 8.6 KB, under the verifiers' 16 KiB, but its signing input is over 4096 bytes.
    const error = await rejects(issuer.sign({ sub: "u", profile: "x".repeat(3500) }), "ERR_INVALID_ARGUMENT");
    expect(error.message).toContain("4096 bytes the signer signs whole");
    expect((await standIn.requests()).length).toBe(before);
    // KMS itself refuses a longer message: the limit is the service's.
    const controller = new AbortController();
    const refused = await rejects(
      signer.sign(new Uint8Array(AWS_KMS_MAX_MESSAGE_LENGTH + 1), { signal: controller.signal }),
      "ERR_SIGNER_REFUSED",
    );
    expect(refused.message).toContain("ValidationException");
    // And signs one of exactly 4096 bytes.
    const signature = await signer.sign(new Uint8Array(AWS_KMS_MAX_MESSAGE_LENGTH).fill(46), {
      signal: controller.signal,
    });
    expect(signature.length).toBe(3309);
  });
});

describe("createAwsKmsSigner pins the key it finds", () => {
  it("takes a key ARN or a key ID, and refuses an answer for another key", async () => {
    const byAlias = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/latticegate-65" });
    const byArn = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: byAlias.keyArn });
    const byId = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: byAlias.keyArn.split("/")[1] ?? "" });
    expect(byArn.publicKey).toEqual(byAlias.publicKey);
    expect(byId.keyArn).toBe(byAlias.keyArn);
    const redirected = "00000000-0000-4000-8000-000000000000";
    for (const kmsKeyId of [redirected, `arn:aws:kms:${standIn.region}:${standIn.account}:key/${redirected}`]) {
      const error = await rejects(createAwsKmsSigner({ client: standIn.client(), kmsKeyId }), "ERR_CONFIGURATION");
      expect(error.message).toContain("another key than kmsKeyId names");
    }
  });

  it("checks expectedThumbprint", async () => {
    const found = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/latticegate-65" });
    const thumbprint = await jwk.thumbprint(found.publicKey);
    const pinned = await createAwsKmsSigner({
      client: standIn.client(),
      kmsKeyId: "alias/latticegate-65",
      expectedThumbprint: thumbprint,
    });
    expect(pinned.keyArn).toBe(found.keyArn);
    const other = await createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/latticegate-44" });
    const error = await rejects(
      createAwsKmsSigner({
        client: standIn.client(),
        kmsKeyId: "alias/latticegate-65",
        expectedThumbprint: await jwk.thumbprint(other.publicKey),
      }),
      "ERR_CONFIGURATION",
    );
    expect(error.message).toContain(`has the thumbprint ${thumbprint}`);
    await rejects(
      createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/latticegate-65", expectedThumbprint: "short" }),
      "ERR_CONFIGURATION",
    );
  });

  it("reports credentials it cannot find now as unavailable, as the Rust signer does", async () => {
    const client = new KMSClient({
      region: standIn.region,
      endpoint: standIn.endpoint,
      maxAttempts: 1,
      credentials: async () => {
        throw Object.assign(new Error("the metadata service did not answer"), { name: "CredentialsProviderError" });
      },
    });
    const error = await rejects(
      createAwsKmsSigner({ client, kmsKeyId: "alias/latticegate-65" }),
      "ERR_SIGNER_UNAVAILABLE",
    );
    expect(error.message).toContain("CredentialsProviderError");
    expect(error.message).not.toContain("metadata service did not answer");
  });
});

describe("what createAwsKmsSigner checks before the first token", () => {
  it("refuses a key that is not an ML-DSA signing key", async () => {
    for (const alias of ["ecc", "spec-mismatch", "encrypt"]) {
      await rejects(createAwsKmsSigner({ client: standIn.client(), kmsKeyId: `alias/${alias}` }), "ERR_CONFIGURATION");
    }
  });

  it("reports a missing or disabled key as refused, and no answer as unavailable", async () => {
    const missing = await rejects(
      createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/no-such-key" }),
      "ERR_SIGNER_REFUSED",
    );
    expect(missing.message).toContain("NotFoundException");
    expect(missing.message).toContain("GetPublicKey");
    const disabled = await rejects(
      createAwsKmsSigner({ client: standIn.client(), kmsKeyId: "alias/disabled" }),
      "ERR_SIGNER_REFUSED",
    );
    expect(disabled.message).toContain("DisabledException");
    // A port nothing listens on: connection refused, after the SDK's own attempts.
    const closed = await new Promise<number>((resolve) => {
      const server = createServer().listen(0, "127.0.0.1", () => {
        const address = server.address();
        server.close(() => resolve(typeof address === "object" && address !== null ? address.port : 0));
      });
    });
    const unreachable = await rejects(
      createAwsKmsSigner({
        client: new KMSClient({
          region: standIn.region,
          endpoint: `http://127.0.0.1:${closed}`,
          credentials: { accessKeyId: "AKIDSTANDIN", secretAccessKey: "stand-in-secret-not-a-credential" },
          maxAttempts: 1,
        }),
        kmsKeyId: "alias/latticegate-65",
      }),
      "ERR_SIGNER_UNAVAILABLE",
    );
    expect(unreachable.kind).toBe("unavailable");
  });

  it("checks its options", async () => {
    for (const options of [
      {},
      { client: standIn.client() },
      { client: {}, kmsKeyId: "alias/latticegate-65" },
      { client: standIn.client(), kmsKeyId: "" },
      { client: standIn.client(), kmsKeyId: "alias/latticegate-65", kid: "" },
      { client: standIn.client(), kmsKeyId: "alias/latticegate-65", timeout: 0 },
    ]) {
      await rejects(createAwsKmsSigner(options as never), "ERR_CONFIGURATION");
    }
    const hint = await rejects(
      createAwsKmsSigner({ client: standIn.client(), keyId: "alias/latticegate-65" } as never),
      "ERR_CONFIGURATION",
    );
    expect(hint.message).toContain("the KMS key is kmsKeyId");
  });
});
