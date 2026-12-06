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
 * `client_id`: pass them in the claims (`sub` is required; `client_id` when
 * the token is issued to an OAuth client); the issuer does not invent them,
 * and refuses `iss`, `aud`, `exp`, `iat`, `nbf` and `jti` from the caller.
 *
 * Rotation: see {@link IssuerOptions.previousKeys} and the package README
 * ("Key rotation").
 *
 * @module
 */

import "#platform";
import { configurationError, invalidArgument, LatticegateError } from "./errors.js";
import { base64url, missingKeyMessage, privateMember, randomBytes } from "./http.js";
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
import { signsTestTokens, TEST_TOKEN_CLAIM } from "./keysource.js";
import { knownOptions, plainCopy } from "./util.js";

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
   * Signs a token for `claims`, which must have `sub` (a non-empty string:
   * RFC 9068, Section 2.2) and may have `scope` (scope names separated by
   * single spaces, RFC 6749, Section 3.3). Adds `iss` (this issuer), `aud`
   * (the `audience` option), `iat` (now, or `currentDate`), `exp` (`iat` plus
   * `expiresIn`, at most 86,400 s) and a random `jti`. `iss`, `aud`, `exp`,
   * `iat`, `nbf` and `jti` in the claims are refused, even with the value
   * the issuer would set: the issuer sets them, so no call can mint a token
   * for another audience, with a longer life or a chosen `jti`.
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

const OPTIONS = ["issuer", "key", "previousKeys", "nextKeys", "audience", "expiresIn"] as const;
const HINTS: Readonly<Record<string, string>> = {
  privateKey: "the option is key (the private JWK, an object or its JSON text)",
  privateJwk: "the option is key (the private JWK, an object or its JSON text)",
  secret: "the option is key (the private JWK); latticegate signs with ML-DSA only, never with a shared secret",
  algorithm: "the algorithm is the key's alg; make the key with jwk.generate(algorithm)",
  iss: "did you mean issuer?",
  aud: "did you mean audience?",
  typ: 'the issuer signs access tokens, typed "at+jwt" (RFC 9068) as verifiers require; for another kind of token, use jwt.sign',
  type: 'the issuer signs access tokens, typed "at+jwt" (RFC 9068) as verifiers require; for another kind of token, use jwt.sign',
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
  options = { ...options }; // one read of each option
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
  if (options.key === undefined || options.key === "") {
    configurationError(missingKeyMessage("the private JWK", "ISSUER_PRIVATE_JWK"));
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

  const self: Issuer = Object.freeze({
    issuer,
    keyId,
    algorithm: publicKey.alg,
    publicKey,
    async sign(given: JwtClaims, givenOptions?: IssueOptions): Promise<string> {
      // One plain copy of each, taken first: everything below checks and signs only the copies.
      const claims = plainCopy(given, "claims") as JwtClaims;
      knownOptions(givenOptions, SIGN_OPTIONS, "options", "ERR_INVALID_ARGUMENT", {
        audience: "the audience is the issuer's audience option; create another issuer for another audience",
        issuer: "every token of this issuer has its iss; create another issuer for another iss",
        type: 'the issuer signs access tokens, typed "at+jwt"',
      });
      const signOptions = givenOptions === undefined ? undefined : { ...givenOptions };
      // The issuer sets iss and aud, even to the values it would set: one rule, with no exception to explain.
      if (claims.iss !== undefined) {
        invalidArgument(
          `claims.iss is set by the issuer (every token of this issuer has iss ${JSON.stringify(issuer)}); ` +
            "leave it out, or create another issuer for another iss",
        );
      }
      if (claims.aud !== undefined) {
        invalidArgument(
          `claims.aud is set by the issuer (every token of this issuer is for ${JSON.stringify(audience)}); leave it out. ` +
            "One issuer serves one audience: for another API, create another issuer with the same key",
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
      if (Object.hasOwn(claims, TEST_TOKEN_CLAIM) && !signsTestTokens(self)) {
        invalidArgument(
          `claims.${TEST_TOKEN_CLAIM} marks the tokens of a test issuer (latticegate/testing), which every real ` +
            "verifier refuses; a real issuer never sets it: leave it out (and never copy user-editable data into it)",
        );
      }
      if (claims.jti !== undefined) {
        invalidArgument(
          "claims.jti is set by the issuer: every token gets a fresh random jti (128 bits, base64url); leave it out",
        );
      }
      if (typeof claims.sub !== "string" || claims.sub === "") {
        const sub: unknown = claims.sub;
        const given =
          sub === undefined
            ? "missing"
            : sub === ""
              ? "empty"
              : sub === null
                ? "null"
                : Array.isArray(sub)
                  ? "an array"
                  : typeof sub === "object"
                    ? "an object"
                    : `a ${typeof sub}`;
        invalidArgument(
          `claims.sub is ${given}; ` +
            "an access token names its subject (RFC 9068, Section 2.2): pass a non-empty string, such as the user's ID " +
            '({ sub: user.id }) or the calling service\'s name ({ sub: "service:billing" })',
        );
      }
      if (claims.client_id !== undefined && (typeof claims.client_id !== "string" || claims.client_id === "")) {
        invalidArgument(
          "claims.client_id must be the OAuth client's ID, a non-empty string (RFC 9068, Section 2.2); leave it out for a token that is not issued to a client",
        );
      }
      if (claims.scope !== undefined && !isScope(claims.scope)) {
        invalidArgument(
          "claims.scope must be one string of scope names separated by single spaces, such as " +
            '"orders:read orders:write" (RFC 6749, Section 3.3): no leading, trailing or double spaces, and only the ' +
            'characters ! and # to ~ other than " and \\ in a name. For no scope, leave it out',
        );
      }
      const full: JwtClaims = { ...claims, iss: issuer, aud: audience, jti: base64url(randomBytes(16)) };
      const expiresIn = signOptions?.expiresIn ?? defaultExpiresIn;
      const token = await signJwt(full, keyText, {
        type: "at+jwt",
        ...(expiresIn === undefined ? {} : { expiresIn }),
        ...(signOptions?.currentDate === undefined ? {} : { currentDate: signOptions.currentDate }),
      });
      if (token.length > MAX_TOKEN_LENGTH) tooLarge(token.length, full);
      return token;
    },
    jwks: async (): Promise<JwkSet> => JSON.parse(setText) as JwkSet,
    jwksResponse: async (): Promise<Response> => new Response(setText, { headers: jwksHeaders }),
  });
  return self;
}

/** The longest token a verifier accepts by default (`jwt.verify`'s `maxTokenLength`, Rust's `DEFAULT_MAX_TOKEN_LEN`). */
const MAX_TOKEN_LENGTH = 16_384;

/** Refuses a token that every default verifier would refuse, naming its largest claim (as Rust's issuer does). */
function tooLarge(length: number, claims: JwtClaims): never {
  let largest = "";
  let size = 0;
  for (const [name, value] of Object.entries(claims)) {
    const bytes = name.length + JSON.stringify(value).length;
    if (bytes > size) [largest, size] = [name, bytes];
  }
  return invalidArgument(
    `the token would be ${length} bytes, more than the ${MAX_TOKEN_LENGTH} a verifier accepts by default, so every ` +
      `default verifier would refuse it; its largest claim is ${JSON.stringify(largest.slice(0, 64))} (about ${size} bytes ` +
      "of JSON): keep access tokens small, and put large data behind an identifier the API can look up",
  );
}

/**
 * Whether `value` is a `scope` value of RFC 6749, Section 3.3:
 * `scope-token *( SP scope-token )`, `scope-token = 1*( %x21 / %x23-5B / %x5D-7E )`.
 * One pass, no regular expression: the claims may carry text a client chose.
 */
function isScope(value: unknown): boolean {
  if (typeof value !== "string" || value === "") return false;
  let afterSpace = true; // a space at the start is a leading space
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x20) {
      if (afterSpace) return false; // a leading or a double space
      afterSpace = true;
    } else if (code < 0x21 || code > 0x7e || code === 0x22 || code === 0x5c) {
      return false;
    } else {
      afterSpace = false;
    }
  }
  return !afterSpace; // a trailing space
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
