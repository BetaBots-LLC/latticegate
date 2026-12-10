// Starts tools/kms-stand-in/kms-stand-in.mjs, the local stand-in for AWS KMS,
// and makes KMS clients that talk to it: the real AWS SDK client, with an
// endpoint override and dummy static credentials. Nothing leaves the machine.

import { type ChildProcess, spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { KMSClient } from "@aws-sdk/client-kms";

const root = dirname(dirname(dirname(dirname(fileURLToPath(import.meta.url)))));
export const STAND_IN = join(root, "tools", "kms-stand-in", "kms-stand-in.mjs");

export interface StandIn {
  readonly endpoint: string;
  readonly region: string;
  readonly account: string;
  /** A KMS client of the AWS SDK, configured for the stand-in. */
  client(options?: { maxAttempts?: number }): KMSClient;
  /** The requests the stand-in has seen (operation, KeyId, MessageType, SigningAlgorithm, message length). */
  requests(): Promise<StandInRequest[]>;
  stop(): void;
}

export interface StandInRequest {
  readonly operation: string;
  readonly keyId: string;
  readonly messageType?: string;
  readonly signingAlgorithm?: string;
  readonly messageLength?: number;
}

export async function startStandIn(): Promise<StandIn> {
  const child: ChildProcess = spawn(process.execPath, [STAND_IN], { stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: child.stdout as NodeJS.ReadableStream });
  // Bounded: a stand-in that never prints its ready line fails the tests after 30 s instead of hanging them.
  let timer: ReturnType<typeof setTimeout> | undefined;
  const first = await new Promise<string>((resolve, reject) => {
    child.once("exit", (code) =>
      reject(new Error(`the KMS stand-in exited with ${code}; build the npm package first`)),
    );
    lines.once("line", resolve);
    timer = setTimeout(() => {
      child.kill();
      reject(new Error("the KMS stand-in did not print its ready line within 30 s"));
    }, 30_000);
  }).finally(() => clearTimeout(timer));
  const { endpoint, region, account } = JSON.parse(first) as { endpoint: string; region: string; account: string };
  return {
    endpoint,
    region,
    account,
    client: (options = {}) =>
      new KMSClient({
        region,
        endpoint,
        credentials: { accessKeyId: "AKIDSTANDIN", secretAccessKey: "stand-in-secret-not-a-credential" },
        ...options,
      }),
    requests: async () => (await (await fetch(`${endpoint}/requests`)).json()) as StandInRequest[],
    stop: () => {
      child.stdin?.end();
      child.kill();
    },
  };
}
