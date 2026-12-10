// Opt-in, never in CI: signs one token with a real AWS KMS key and verifies
// it with the ordinary jwt.verify. Skipped unless LATTICEGATE_AWS_KMS_TEST_KEY
// names an ML-DSA key (an alias or a key ARN); credentials and Region come
// from the SDK's default chain. One GetPublicKey and one Sign request:
//
//   LATTICEGATE_AWS_KMS_TEST_KEY=alias/latticegate-test AWS_REGION=eu-west-1 pnpm --filter latticegate-aws-kms test

import { KMSClient } from "@aws-sdk/client-kms";
import { jwt } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { describe, expect, it } from "vitest";
import { createAwsKmsSigner } from "../dist/index.js";

const key = process.env.LATTICEGATE_AWS_KMS_TEST_KEY;

describe.skipIf(key === undefined)("against real AWS KMS (opt-in: LATTICEGATE_AWS_KMS_TEST_KEY)", () => {
  it("signs tokens that the ordinary verifier accepts", async () => {
    const signer = await createAwsKmsSigner({ client: new KMSClient({}), kmsKeyId: key ?? "" });
    const issuer = await createIssuer({
      issuer: "https://kms-test.latticegate.dev",
      audience: "latticegate-aws-kms-test",
      signer,
    });
    const token = await issuer.sign({ sub: "real-kms-test" });
    const { claims } = await jwt.verify(token, await issuer.jwks(), {
      algorithms: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
      issuer: "https://kms-test.latticegate.dev",
      audience: "latticegate-aws-kms-test",
      typ: "at+jwt",
    });
    expect(claims.sub).toBe("real-kms-test");
  });
});
