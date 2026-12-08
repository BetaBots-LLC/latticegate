// The playground takes public keys and tokens only. Anything that looks like
// a private key or a shared secret is refused before anything is done with
// it, and the field it was pasted into is emptied.

/** JWK members that hold a secret: AKP (priv), EC and OKP (d), RSA (d, p, q, dp, dq, qi), oct (k). */
const SECRET_MEMBERS = ["priv", "seed", "d", "p", "q", "dp", "dq", "qi", "k"];
const SECRET_MEMBER = new RegExp(`"(${SECRET_MEMBERS.join("|")})"\\s*:`);

export type Refusal = { what: "private key" | "shared secret" };

const secretIn = (value: unknown, depth = 0): Refusal | undefined => {
  if (depth > 8 || typeof value !== "object" || value === null) return undefined;
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = secretIn(item, depth + 1);
      if (found) return found;
    }
    return undefined;
  }
  const record = value as Record<string, unknown>;
  if ("k" in record && record.kty === "oct") return { what: "shared secret" };
  if (SECRET_MEMBERS.some((member) => member !== "k" && member in record)) return { what: "private key" };
  for (const item of Object.values(record)) {
    const found = secretIn(item, depth + 1);
    if (found) return found;
  }
  return undefined;
};

/**
 * Whether pasted text holds a private key or a shared secret: a PEM private
 * key, or JSON (whole, or the start of it) with a member that only private
 * or symmetric JWKs have.
 */
export const secretInText = (text: string): Refusal | undefined => {
  if (/PRIVATE KEY/.test(text)) return { what: "private key" };
  try {
    const found = secretIn(JSON.parse(text));
    if (found) return found;
  } catch {
    // Not complete JSON: look at the member names instead.
  }
  const member = SECRET_MEMBER.exec(text)?.[1];
  if (member === "k") return { what: "shared secret" };
  return member ? { what: "private key" } : undefined;
};

/** What the page says when it refuses a secret. */
export const refusalMessage = (refusal: Refusal) =>
  refusal.what === "shared secret"
    ? "Refused: this is a shared secret (a JWK with “k”). The playground takes public keys only, so that it never invites anyone to paste a secret that signs real tokens. Nothing was done with it, and the field is empty again."
    : "Refused: this is a private key. The playground takes public keys only: a private key signs tokens and belongs only where they are made. Nothing was done with it, and the field is empty again. Paste the public key instead (the JWK without “priv” or “d”).";
