// Reading a compact JWT without verifying it: base64url and JSON.parse, in
// this page. The npm package deliberately has no call that reads a token
// without verifying it, so the playground does this part itself; whatever it
// shows is labelled "not verified" until jwt.verify accepts the token.

export type Decoded = {
  /** The token as it will be verified: trimmed, without a "Bearer " prefix. */
  token: string;
  /** Bytes of the token as sent (it is ASCII, so its length). */
  bytes: number;
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
  /** Decoded bytes of each part. */
  parts: { header: number; claims: number; signature: number };
  /** Notes about how the text was read, for example a removed "Bearer " prefix. */
  notes: string[];
};

export type DecodeResult = { ok: true; value: Decoded } | { ok: false; problem: string };

const BASE64URL = /^[A-Za-z0-9_-]*$/;

/** The bytes of a base64url string (RFC 4648 §5, without padding), or undefined if it is not one. */
export const base64urlBytes = (text: string): Uint8Array | undefined => {
  if (!BASE64URL.test(text) || text.length % 4 === 1) return undefined;
  const base64 = text
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(text.length / 4) * 4, "=");
  try {
    return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
  } catch {
    return undefined;
  }
};

const utf8 = new TextDecoder("utf-8", { fatal: true });

const jsonObject = (bytes: Uint8Array): Record<string, unknown> | undefined => {
  try {
    const value: unknown = JSON.parse(utf8.decode(bytes));
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
};

/** Decodes a pasted compact JWS/JWT. Every problem says what to paste instead. */
export const decodeToken = (input: string): DecodeResult => {
  const notes: string[] = [];
  let token = input.trim();
  const bearer = /^bearer\s+/i.exec(token);
  if (bearer) {
    token = token.slice(bearer[0].length).trim();
    notes.push("The “Bearer ” prefix was removed: it belongs to the Authorization header, not to the token.");
  }
  if (/\s/.test(token)) {
    token = token.replace(/\s+/g, "");
    notes.push("Spaces and line breaks were removed: a token has none, so they came with the copy.");
  }
  const segments = token.split(".");
  if (segments.length === 5) {
    return {
      ok: false,
      problem:
        "This has five parts, as an encrypted token (JWE) has. The playground reads signed tokens, which have three: paste one of those.",
    };
  }
  if (segments.length !== 3) {
    return {
      ok: false,
      problem: `This has ${segments.length} part${segments.length === 1 ? "" : "s"}; a token has three, separated by dots: header.claims.signature. Copy the token again, whole.`,
    };
  }
  const [headerText = "", claimsText = "", signatureText = ""] = segments;
  const headerBytes = base64urlBytes(headerText);
  const claimsBytes = base64urlBytes(claimsText);
  const signatureBytes = base64urlBytes(signatureText);
  if (!headerBytes || !claimsBytes || !signatureBytes) {
    const which = !headerBytes ? "header" : !claimsBytes ? "claims" : "signature";
    return {
      ok: false,
      problem: `The ${which} part is not base64url (letters, digits, “-” and “_”, no padding). Copy the token again, whole.`,
    };
  }
  const header = jsonObject(headerBytes);
  if (!header) return { ok: false, problem: "The header part is not a JSON object. Copy the token again, whole." };
  const claims = jsonObject(claimsBytes);
  if (!claims) {
    return {
      ok: false,
      problem: "The claims part is not a JSON object, as a JSON Web Token's claims are. Paste a JSON Web Token.",
    };
  }
  return {
    ok: true,
    value: {
      token,
      bytes: token.length,
      header,
      claims,
      parts: { header: headerBytes.length, claims: claimsBytes.length, signature: signatureBytes.length },
      notes,
    },
  };
};

export type AlgorithmKind = "post-quantum" | "classical" | "mac" | "none" | "unknown";

export type AlgorithmInfo = { kind: AlgorithmKind; label: string; line: string };

/** What a token's `alg` means, in one line. */
export const describeAlgorithm = (alg: unknown): AlgorithmInfo => {
  const name = typeof alg === "string" ? alg : "";
  if (/^ML-DSA-(44|65|87)$/.test(name)) {
    return {
      kind: "post-quantum",
      label: "Post-quantum",
      line: "An ML-DSA signature (FIPS 204), as RFC 9964 puts it in JSON Web Tokens.",
    };
  }
  if (/^(RS|PS|ES)(256|384|512)$|^ES256K$|^EdDSA$|^Ed25519$|^Ed448$/.test(name)) {
    return {
      kind: "classical",
      label: "Classical: quantum-vulnerable",
      line: "A large quantum computer could forge this signature. latticegate verifies it only during a migration, and not on this page.",
    };
  }
  if (/^HS(256|384|512)$/.test(name)) {
    return {
      kind: "mac",
      label: "Not a signature",
      line: "A code made with a shared secret (HMAC): every service that can check the token can also make one.",
    };
  }
  if (name.toLowerCase() === "none") {
    return {
      kind: "none",
      label: "Not signed",
      line: "No signature at all: anyone can write this token. A verifier must refuse it.",
    };
  }
  return {
    kind: "unknown",
    label: "Unknown algorithm",
    line:
      name === ""
        ? "The header names no algorithm (alg). A verifier must refuse the token."
        : "latticegate does not know this algorithm and refuses the token.",
  };
};
