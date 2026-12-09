// Independent copies of the built package, each with its own module state:
// its own crypto switch, self-test results and WebAssembly instance. The
// tests of decision record 0014 need several in one process (one forced to
// each path, one with a planted wrong known answer), which one import of
// dist/node.js cannot give.

import { cpSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll } from "vitest";

export type Package = typeof import("../dist/node.js");

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const made: string[] = [];
const directories = new WeakMap<object, string>();

/** The dist directory of a copy made by {@link freshCopy}. */
export function dirOf(lg: Package): string {
  const dir = directories.get(lg);
  if (dir === undefined) throw new Error("not a copy made by freshCopy");
  return dir;
}

/** Rewrites the self-test vectors of a copy (dist/selftest-vectors.js). */
export function plantVectors(
  copy: string,
  change: (vectors: Record<string, Record<string, Record<string, string>>>) => void,
): void {
  const file = join(copy, "selftest-vectors.js");
  const text = readFileSync(file, "utf8");
  const start = text.indexOf("export const vectors = ") + "export const vectors = ".length;
  const vectors = JSON.parse(text.slice(start).replace(/;\s*$/, ""));
  change(vectors);
  writeFileSync(file, `${text.slice(0, start)}${JSON.stringify(vectors)};\n`);
}

/** Flips one bit of a base64 byte string. */
export function flipBase64(value: string, at = 0): string {
  const bytes = Buffer.from(value, "base64");
  bytes[at % bytes.length] = (bytes[at % bytes.length] ?? 0) ^ 1;
  return bytes.toString("base64");
}

afterAll(() => {
  for (const dir of made) rmSync(dir, { recursive: true, force: true });
});

/**
 * Imports a fresh copy of dist/. `mutate` may change its files first (given
 * the copy's dist directory); `env` is the environment while it is imported,
 * which is when the Node.js entry reads LATTICEGATE_CRYPTO.
 */
export async function freshCopy(
  options: { mutate?: (copy: string) => void; env?: Record<string, string | undefined> } = {},
): Promise<Package> {
  // The real path: module URLs must be the ones the copy's own relative imports resolve to.
  const root = realpathSync(mkdtempSync(join(process.env.LATTICEGATE_TMP ?? tmpdir(), "latticegate-copy-")));
  made.push(root);
  const copy = join(root, "dist");
  cpSync(dist, copy, { recursive: true });
  options.mutate?.(copy);
  const saved = new Map<string, string | undefined>();
  for (const [name, value] of Object.entries(options.env ?? {})) {
    saved.set(name, process.env[name]);
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  try {
    const lg = (await import(pathToFileURL(join(copy, "node.js")).href)) as Package;
    directories.set(lg, copy);
    return lg;
  } finally {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

/** A copy forced to one path with `init({ crypto })`. */
export async function copyOn(path: "wasm" | "runtime" | "auto"): Promise<Package> {
  const lg = await freshCopy();
  await lg.init({ crypto: path });
  return lg;
}

/** Whether this runtime has WebCrypto ML-DSA and ML-KEM with seed import (Node.js 24.7 and later). */
export async function runtimeHasMlDsaAndMlKem(): Promise<boolean> {
  try {
    const subtle = globalThis.crypto.subtle as unknown as {
      importKey(f: string, d: Uint8Array, a: { name: string }, e: boolean, u: string[]): Promise<CryptoKey>;
    };
    await subtle.importKey("raw-seed", new Uint8Array(32), { name: "ML-DSA-65" }, false, ["sign"]);
    await subtle.importKey("raw-seed", new Uint8Array(64), { name: "ML-KEM-768" }, false, ["decapsulateBits"]);
    return true;
  } catch {
    return false;
  }
}
