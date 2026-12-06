/**
 * Issuing tokens and publishing the keys that verify them.
 *
 * ```ts
 * import { createIssuer } from "latticegate/issuer";
 *
 * const issuer = await createIssuer({
 *   issuer: "https://id.example.com",
 *   key: process.env.ISSUER_PRIVATE_JWK, // the JSON of jwk.generate()
 *   audience: "orders-api",
 * });
 * const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
 * // GET /.well-known/jwks.json:
 * return issuer.jwksResponse();
 * ```
 *
 * Tokens are access tokens typed as RFC 9068 defines: header
 * `typ: "at+jwt"`, claims `iss` (always this issuer's), `aud`, `iat`, `exp`
 * (five minutes by default) and a random `jti`. Verifiers made with
 * `latticegate/auth` expect exactly that. RFC 9068 also requires `sub` and
 * `client_id`: pass them in the claims (`client_id` when the token is issued
 * to an OAuth client); the issuer does not invent them.
 *
 * Rotation: see {@link IssuerOptions.previousKeys} and the package README
 * ("Key rotation").
 *
 * @module
 */

import "#platform";
import { configurationError, invalidArgument, LatticegateError } from "./errors.js";
import { base64url, privateMember, randomBytes } from "./http.js";
import {
  type JwkSet,
  type JwsAlgorithm,
  keySet,
  type PrivateJwk,
  type PublicJwk,
  thumbprint,
  toPublic,
} from "./jwk.js";
import { type JwtClaims, sign as signJwt } from "./jwt.js";
import { knownOptions } from "./util.js";

/** Options for {@link createIssuer}. */
export interface IssuerOptions {
  /** The `iss` of every token, usually your origin: `"https://id.example.com"`. */
  readonly issuer: string;
  /**
   * The private signing key: a private JWK from `jwk.generate()`, as an
   * object or as its JSON text, so `process.env.ISSUER_PRIVATE_JWK` works as
   * is. Keep it in a secret manager, never in the repository.
   */
  readonly key: PrivateJwk | string | undefined;
  /**
   * Public JWKs of keys this issuer signed with before, published so that
   * their tokens keep verifying until they expire. Private JWKs are refused.
   */
  readonly previousKeys?: readonly (PublicJwk | string)[];
  /**
   * Public JWKs of the key you will switch to next, published ahead of time
   * so that every verifier already has it when the first token signed with
   * it arrives. Private JWKs are refused.
   */
  readonly nextKeys?: readonly (PublicJwk | string)[];
  /**
   * The `aud` of every token: the API (or APIs) they are for, such as
   * `"orders-api"`. Required: a token without an audience is refused by
   * every verifier. To issue tokens for another API, create another issuer
   * with the same key.
   */
  readonly audience: string | readonly string[];
  /** Token lifetime in seconds. Default 300 (five minutes), at most 86400. */
  readonly expiresIn?: number;
  /** The `typ` header. Default `"at+jwt"` (RFC 9068 access tokens). */
  readonly type?: string;
}

/** Options for {@link Issuer.sign}. */
export interface IssueOptions {
  /** Lifetime of this token in seconds, instead of the issuer's. */
  readonly expiresIn?: number;
  /** The time used for `iat`. Default: now. For tests. */
  readonly currentDate?: Date;
}

/** What {@link createIssuer} returns. */
export interface Issuer {
  /** The `iss` of every token. */
  readonly issuer: string;
  /** The `kid` of the signing key (its RFC 9964 thumbprint unless the JWK names another). */
  readonly keyId: string;
  /** The signing key's algorithm, for example `"ML-DSA-65"`. */
  readonly algorithm: JwsAlgorithm;
  /** The signing key's public JWK. */
  readonly publicKey: PublicJwk;
  /**
   * Signs a token. Adds `iss` (refused if the claims name another issuer),
   * `aud` (the `audience` option; another `aud` in the claims is refused), `iat` (now, or `currentDate`), `exp` (`iat` plus
   * `expiresIn`, at most 86,400 s) and a random `jti` unless the claims have
   * one. `exp`, `iat` and `nbf` in the claims are refused: the issuer owns
   * the token's lifetime.
   */
  sign(claims: JwtClaims, options?: IssueOptions): Promise<string>;
  /** The public JWK Set to serve at `/.well-known/jwks.json`: the current key, then `nextKeys`, then `previousKeys`. */
  jwks(): Promise<JwkSet>;
  /** {@link jwks} as a `Response` with {@link jwksHeaders}. */
  jwksResponse(): Promise<Response>;
}

/**
 * Headers for a JWK Set response: JSON, cacheable for five minutes (the
 * default `maxAge` of `createRemoteJwkSet`), no content sniffing.
 */
export const jwksHeaders: Readonly<Record<string, string>> = Object.freeze({
  "content-type": "application/json; charset=utf-8",
  "cache-control": "public, max-age=300",
  "x-content-type-options": "nosniff",
});

const OPTIONS = ["issuer", "key", "previousKeys", "nextKeys", "audience", "expiresIn", "type"] as const;
const HINTS: Readonly<Record<string, string>> = {
  privateKey: "the option is key (the private JWK, an object or its JSON text)",
  privateJwk: "the option is key (the private JWK, an object or its JSON text)",
  secret: "the option is key (the private JWK); latticegate signs with ML-DSA only, never with a shared secret",
  algorithm: "the algorithm is the key's alg; make the key with jwk.generate(algorithm)",
  iss: "did you mean issuer?",
  aud: "did you mean audience?",
  typ: "did you mean type?",
  keys: "the signing key is key; keys published for verification only are previousKeys and nextKeys",
};
const SIGN_OPTIONS = ["expiresIn", "currentDate"] as const;

/**
 * Creates an issuer from a private JWK. Validates the key (including that
 * its public part matches its seed, RFC 9964, Section 7.4) and the
 * published keys at once, so a wrong secret stops your server at start-up
 * instead of failing the first sign-in.
 */
export async function createIssuer(options: IssuerOptions): Promise<Issuer> {
  if (typeof options !== "object" || options === null) {
    configurationError("createIssuer needs { issuer, key }");
  }
  knownOptions(options, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  if (typeof options.issuer !== "string" || options.issuer === "") {
    configurationError('options.issuer must be the iss of your tokens, such as "https://id.example.com"');
  }
  const issuer = options.issuer;
  // Read every option now, before the first await: changing the caller's
  // objects later (or while the key is being checked) changes nothing here.
  const defaultExpiresIn = options.expiresIn;
  const nextInput = copyList(options.nextKeys);
  const previousInput = copyList(options.previousKeys);
  const audienceInput = options.audience;
  const typeInput = options.type;
  if (options.key === undefined || options.key === "") {
    configurationError(
      "options.key is missing: pass the private JWK (for example process.env.ISSUER_PRIVATE_JWK). Make one with\n" +
        "  node -e \"import('latticegate').then(async ({ jwk }) => console.log(JSON.stringify(await jwk.generate())))\"\n" +
        "and store the output in your secret manager.",
    );
  }
  let keyText: string;
  if (typeof options.key === "string") {
    keyText = options.key;
  } else if (typeof options.key === "object" && options.key !== null) {
    keyText = JSON.stringify(options.key);
  } else {
    return configurationError("options.key must be a private JWK object or its JSON text");
  }
  let publicKey: PublicJwk;
  try {
    publicKey = await toPublic(keyText);
  } catch (error) {
    if (error instanceof LatticegateError) {
      throw new LatticegateError(
        "ERR_CONFIGURATION",
        `options.key is not a usable private JWK: ${error.message}`,
        "configuration",
        { cause: error },
      );
    }
    throw error;
  }
  const keyId = publicKey.kid ?? (await thumbprint(publicKey));
  const audience = audienceOption(audienceInput);
  if (audience === undefined) {
    return configurationError(
      'options.audience is required: the aud of the tokens, the API they are for, such as "orders-api". ' +
        "To issue tokens for several APIs, create one issuer per audience (they can share the key)",
    );
  }
  if (defaultExpiresIn !== undefined) {
    const e = defaultExpiresIn;
    if (typeof e !== "number" || !Number.isSafeInteger(e) || e < 1 || e > 86_400) {
      configurationError(`options.expiresIn must be whole seconds between 1 and 86400, got ${String(e)}`);
    }
  }
  if (typeInput !== undefined && (typeof typeInput !== "string" || typeInput === "")) {
    configurationError('options.type must be a non-empty string such as "at+jwt"');
  }
  const type = typeInput ?? "at+jwt";
  const next = await publishedKeys(nextInput, "nextKeys");
  const previous = await publishedKeys(previousInput, "previousKeys");
  const seen = new Set([keyId]);
  for (const [name, key] of [
    ...next.map((k) => ["nextKeys", k] as const),
    ...previous.map((k) => ["previousKeys", k] as const),
  ]) {
    const kid = key.kid ?? (await thumbprint(key));
    if (seen.has(kid)) {
      configurationError(
        `${name} contains a key with kid ${JSON.stringify(kid)}, which is already published (the signing key or another entry); list each key once`,
      );
    }
    seen.add(kid);
  }
  const set = await keySet([publicKey, ...next, ...previous]);
  const setText = JSON.stringify(set);

  return Object.freeze({
    issuer,
    keyId,
    algorithm: publicKey.alg,
    publicKey,
    async sign(claims: JwtClaims, signOptions?: IssueOptions): Promise<string> {
      if (typeof claims !== "object" || claims === null || Array.isArray(claims)) {
        invalidArgument("claims must be an object, for example { sub: user.id }");
      }
      knownOptions(signOptions, SIGN_OPTIONS, "options", "ERR_INVALID_ARGUMENT", {
        audience: "the audience is the issuer's audience option; create another issuer for another audience",
        issuer: "every token of this issuer has its iss; create another issuer for another iss",
        type: "the typ header is the issuer's type option",
      });
      if (claims.iss !== undefined && claims.iss !== issuer) {
        invalidArgument(
          `claims.iss is ${JSON.stringify(claims.iss)}, but this issuer signs as ${JSON.stringify(issuer)}; leave iss out, or create another issuer for that iss`,
        );
      }
      // The issuer owns the time claims: iat is always now (or currentDate), exp
      // is iat plus expiresIn (at most 86,400 s), and there is no nbf. A caller
      // cannot mint a token that outlives the issuer's limit by setting exp.
      for (const claim of ["exp", "iat", "nbf"] as const) {
        if (claims[claim] !== undefined) {
          invalidArgument(
            `claims.${claim} is set by the issuer: leave it out and use the expiresIn option (seconds, at most 86400) ` +
              "for the lifetime, or currentDate for the time of issue; tokens are valid from the moment they are issued",
          );
        }
      }
      if (claims.aud !== undefined && JSON.stringify(claims.aud) !== JSON.stringify(audience)) {
        invalidArgument(
          `claims.aud is ${JSON.stringify(claims.aud)}, but this issuer's tokens are for ${JSON.stringify(audience)}; leave aud out, or create another issuer for that audience`,
        );
      }
      const full: JwtClaims = { ...claims, iss: issuer, aud: audience };
      full.jti ??= base64url(randomBytes(16));
      const expiresIn = signOptions?.expiresIn ?? defaultExpiresIn;
      return signJwt(full, keyText, {
        type,
        ...(expiresIn === undefined ? {} : { expiresIn }),
        ...(signOptions?.currentDate === undefined ? {} : { currentDate: signOptions.currentDate }),
      });
    },
    jwks: async (): Promise<JwkSet> => JSON.parse(setText) as JwkSet,
    jwksResponse: async (): Promise<Response> => new Response(setText, { headers: jwksHeaders }),
  });
}

/** A shallow copy of an array option (its entries are JWKs, read once), or the value itself if it is not an array. */
function copyList(value: unknown): unknown {
  return Array.isArray(value)
    ? value.map((entry) => (typeof entry === "object" && entry !== null ? { ...entry } : entry))
    : value;
}

function audienceOption(value: unknown): string | string[] | undefined {
  if (value === undefined) return undefined;
  if (typeof value === "string" && value !== "") return value;
  if (Array.isArray(value) && value.length > 0 && value.every((a) => typeof a === "string" && a !== "")) {
    return [...value];
  }
  return configurationError("options.audience must be a non-empty string or an array of them");
}

async function publishedKeys(value: unknown, name: string): Promise<PublicJwk[]> {
  if (value === undefined) return [];
  if (!Array.isArray(value)) configurationError(`options.${name} must be an array of public JWKs`);
  const keys: PublicJwk[] = [];
  for (const [index, entry] of value.entries()) {
    let parsed: unknown = entry;
    if (typeof entry === "string") {
      try {
        parsed = JSON.parse(entry);
      } catch {
        configurationError(`options.${name}[${index}] is not valid JSON`);
      }
    }
    const secret = privateMember(parsed);
    if (secret !== undefined) {
      configurationError(
        `options.${name}[${index}] contains private key material (${secret}); publish public keys only: pass await jwk.toPublic(key)`,
      );
    }
    try {
      const [key] = (await keySet([parsed as PublicJwk])).keys;
      if (key !== undefined) keys.push(key);
    } catch (error) {
      throw new LatticegateError(
        "ERR_CONFIGURATION",
        `options.${name}[${index}] is not a usable public JWK: ${error instanceof Error ? error.message : String(error)}`,
        "configuration",
        { cause: error },
      );
    }
  }
  return keys;
}
