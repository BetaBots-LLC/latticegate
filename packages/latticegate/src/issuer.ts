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
 * A key held in a key-management service: pass a {@link Signer} as
 * `signer` instead of `key` (decision record 0019; AWS KMS: the package
 * `latticegate-aws-kms`).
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
import { type JwtClaims, sign as signJwt, verify as verifyJwt } from "./jwt.js";
import { finishSigned, prepareForSigner, signatureLengthOf } from "./jwt-split.js";
import { signsTestTokens, TEST_TOKEN_CLAIM } from "./keysource.js";
import { epochSeconds, integer, json, knownOptions, plainCopy } from "./util.js";

/** What a {@link Signer}'s `sign` receives besides the bytes to sign. */
export interface SignerSignOptions {
  /**
   * Aborted when the issuer stops waiting (`signerTimeout`): stop the
   * request, for example by passing it to the SDK call as `abortSignal`.
   */
  readonly signal: AbortSignal;
}

/**
 * A signing key held elsewhere: a key-management service or a hardware
 * module that signs the bytes it is given and never hands out the private
 * key (decision record 0019). Pass one to {@link createIssuer} as `signer`
 * instead of `key`; `createAwsKmsSigner` from the package
 * `latticegate-aws-kms` makes one for AWS KMS.
 *
 * The issuer reads `algorithm`, `publicKey` and `maxMessageLength` once,
 * when it is created, checks that they agree, and verifies every signature
 * the signer returns with that public key, through `jwt.verify`, before it
 * returns a token. What `sign` receives is the token's whole JWS signing
 * input (`BASE64URL(header) "." BASE64URL(claims)`, RFC 7515, Section
 * 5.1): the token's header and claims leave the process. It must sign
 * exactly those bytes with ML-DSA and the empty context (RFC 9964,
 * Section 5).
 */
export interface Signer {
  /** The ML-DSA parameter set of the key, for example `"ML-DSA-65"`: the `alg` of every token. */
  readonly algorithm: JwsAlgorithm;
  /**
   * The public key, as a public JWK with the same `alg`. Its `kid`, if it
   * has one, is the `kid` of the tokens; otherwise the RFC 9964
   * thumbprint is, as for a private key.
   */
  readonly publicKey: PublicJwk;
  /**
   * The longest message the signer signs whole, in bytes (AWS KMS: 4096).
   * A token whose signing input is longer is refused before anything is
   * sent; it is never cut or signed in another form. Absent: no limit.
   */
  readonly maxMessageLength?: number;
  /**
   * Signs `message` and resolves to the signature. Reject with a
   * `LatticegateError` whose code is `ERR_SIGNER_UNAVAILABLE` (try again
   * later), `ERR_SIGNER_REFUSED` (the service refused; retrying will not
   * help) or `ERR_SIGNER_SIGNATURE_INVALID` (the service's answer is not
   * usable) to say why; anything else thrown is `ERR_SIGNER_UNAVAILABLE`.
   *
   * It must not block the event loop (a synchronous HSM call, a busy wait):
   * the deadline is a timer, which cannot fire while it blocks. An answer
   * that comes after the deadline all the same is discarded, and the call
   * fails with `ERR_SIGNER_UNAVAILABLE`. A listener of `signal` that throws
   * is reported by the platform as any event listener's error is (in
   * Node.js, an uncaught exception); the issuer's deadline holds regardless.
   */
  sign(message: Uint8Array, options: SignerSignOptions): Promise<Uint8Array>;
}

/** Options for {@link createIssuer}. */
export interface IssuerOptions {
  /** The `iss` of every token, usually your origin: `"https://id.example.com"`. */
  readonly issuer: string;
  /**
   * The private signing key: a private JWK from `jwk.generate()`, as an
   * object or as its JSON text, so `process.env.ISSUER_PRIVATE_JWK` works as
   * is. Keep it in a secret manager, never in the repository. Give either
   * `key` or `signer`.
   */
  readonly key?: PrivateJwk | string | undefined;
  /**
   * A key held in a key-management service, instead of `key`: see
   * {@link Signer}. Tokens are then signed by the service, and every
   * signature is verified before a token is returned.
   */
  readonly signer?: Signer;
  /**
   * How long one signature from `signer` may take, in seconds, before the
   * issuer gives up with `ERR_SIGNER_UNAVAILABLE` and aborts the signer's
   * `signal`. Default 5, more than 0 and at most 60. Only with `signer`.
   */
  readonly signerTimeout?: number;
  /**
   * How many signatures the issuer waits for from `signer` at once; one more
   * fails at once with `ERR_SIGNER_UNAVAILABLE`, without asking the signer,
   * so that a flood of requests while the service is slow or throttling ties
   * up neither its quota nor the issuer's memory. Default 128, from 1 to
   * 10000. Only with `signer`.
   */
  readonly maxSignaturesInFlight?: number;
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

const OPTIONS = [
  "issuer",
  "key",
  "signer",
  "signerTimeout",
  "maxSignaturesInFlight",
  "previousKeys",
  "nextKeys",
  "audience",
  "expiresIn",
] as const;
const HINTS: Readonly<Record<string, string>> = {
  kms: "a key in a key-management service is the signer option: signer: await createAwsKmsSigner({ client, kmsKeyId }) from latticegate-aws-kms",
  timeout: "the time a signer may take is signerTimeout (seconds)",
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
 * Creates an issuer from a private JWK, or from a {@link Signer} that holds
 * the key in a key-management service. Validates the key (including that
 * its public part matches its seed, RFC 9964, Section 7.4), or what the
 * signer states (its algorithm and its public key agree), and the
 * published keys at once, so a wrong secret stops your server at start-up
 * instead of failing the first sign-in.
 */
export async function createIssuer(options: IssuerOptions): Promise<Issuer> {
  if (typeof options !== "object" || options === null) {
    configurationError("createIssuer needs { issuer, key } (or { issuer, signer })");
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
  const signerInput = options.signer;
  const signerTimeoutInput = options.signerTimeout;
  const inFlightInput = options.maxSignaturesInFlight;
  if (signerInput !== undefined && options.key !== undefined) {
    configurationError(
      "options.key and options.signer are both given: an issuer signs with one key, held either in this process (key) " +
        "or in a key-management service (signer); keep one",
    );
  }
  if (signerInput === undefined && signerTimeoutInput !== undefined) {
    configurationError(
      "options.signerTimeout bounds the time of a signer, and this issuer has none: remove it, or pass signer",
    );
  }
  if (signerInput === undefined && inFlightInput !== undefined) {
    configurationError(
      "options.maxSignaturesInFlight bounds the signatures a signer makes at once, and this issuer has none: remove it, or pass signer",
    );
  }
  // Read now, before the first await: the signer's members are read once.
  const remote = signerInput === undefined ? undefined : readSigner(signerInput, signerTimeoutInput, inFlightInput);
  let keyText: string | undefined;
  let publicKey: PublicJwk;
  if (remote !== undefined) {
    publicKey = await signerPublicKey(remote);
  } else {
    if (options.key === undefined || options.key === "") {
      configurationError(
        `${missingKeyMessage("the private JWK", "ISSUER_PRIVATE_JWK")} For a key held in a key-management service, pass signer instead.`,
      );
    }
    if (typeof options.key === "string") {
      keyText = options.key;
    } else if (typeof options.key === "object" && options.key !== null) {
      keyText = JSON.stringify(options.key);
    } else {
      return configurationError("options.key must be a private JWK object or its JSON text");
    }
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
  // The key the tokens name and are verified with: a frozen copy of its own, so that changing the
  // `publicKey` the issuer exposes (a separate copy) changes neither the header nor the check.
  const signingKey: PublicJwk = Object.freeze({ ...publicKey, kid: keyId });
  const set = await keySet([signingKey, ...next, ...previous]);
  const setText = JSON.stringify(set);

  const self: Issuer = Object.freeze({
    issuer,
    keyId,
    algorithm: signingKey.alg,
    publicKey: { ...publicKey },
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
      if (remote !== undefined) {
        return signRemotely(remote, signingKey, full, issuer, audience, expiresIn, signOptions?.currentDate);
      }
      if (keyText === undefined) return configurationError("the issuer has neither a key nor a signer");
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

/** The name and the approximate JSON size of the largest claim, for the refusals of a token for its size. */
function largestClaim(claims: JwtClaims): [string, number] {
  let largest = "";
  let size = 0;
  for (const [name, value] of Object.entries(claims)) {
    const bytes = name.length + JSON.stringify(value).length;
    if (bytes > size) [largest, size] = [name, bytes];
  }
  return [largest, size];
}

/** Refuses a token that every default verifier would refuse, naming its largest claim (as Rust's issuer does). */
function tooLarge(length: number, claims: JwtClaims): never {
  const [largest, size] = largestClaim(claims);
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

// ------------------------------------------------------------- remote signers (decision record 0019)

/** The default and the largest `signerTimeout`, in seconds. */
const DEFAULT_SIGNER_TIMEOUT = 5;
const MAX_SIGNER_TIMEOUT = 60;
/** The default and the largest `maxSignaturesInFlight` (Rust: the same constants). */
const DEFAULT_MAX_SIGNATURES_IN_FLIGHT = 128;
const MAX_SIGNATURES_IN_FLIGHT = 10_000;

/** A signer as the issuer holds it: each member read once, when the issuer was created. */
interface RemoteSigner {
  readonly algorithm: JwsAlgorithm;
  readonly publicKey: unknown;
  readonly maxMessageLength: number | undefined;
  readonly sign: Signer["sign"];
  readonly target: object;
  /** Seconds. */
  readonly timeout: number;
  readonly maxInFlight: number;
  /** The signatures waiting now: the one mutable member. */
  readonly slots: { inFlight: number };
}

/** Reads and checks what a signer states, each member once. */
function readSigner(value: unknown, timeoutInput: unknown, inFlightInput: unknown): RemoteSigner {
  if (typeof value !== "object" || value === null) {
    return configurationError(
      "options.signer must be a signer { algorithm, publicKey, sign }, such as await createAwsKmsSigner({ client, kmsKeyId }) from latticegate-aws-kms",
    );
  }
  const { algorithm, publicKey, maxMessageLength, sign } = value as Record<string, unknown>;
  if (typeof sign !== "function") {
    configurationError("options.signer.sign must be a function (message, { signal }) => Promise<Uint8Array>");
  }
  if (algorithm !== "ML-DSA-44" && algorithm !== "ML-DSA-65" && algorithm !== "ML-DSA-87") {
    configurationError(
      `options.signer.algorithm is ${shown(algorithm)}; an issuer signs with ML-DSA-44, ML-DSA-65 or ML-DSA-87 only: ` +
        "make the signer with an ML-DSA key (in AWS KMS, key spec ML_DSA_65)",
    );
  }
  if (
    maxMessageLength !== undefined &&
    (typeof maxMessageLength !== "number" || !Number.isSafeInteger(maxMessageLength) || maxMessageLength < 1)
  ) {
    configurationError(
      `options.signer.maxMessageLength must be a whole number of bytes above 0, or absent; got ${shown(maxMessageLength)}`,
    );
  }
  let timeout = DEFAULT_SIGNER_TIMEOUT;
  if (timeoutInput !== undefined) {
    if (
      typeof timeoutInput !== "number" ||
      !Number.isFinite(timeoutInput) ||
      timeoutInput <= 0 ||
      timeoutInput > MAX_SIGNER_TIMEOUT
    ) {
      configurationError(
        `options.signerTimeout must be seconds, more than 0 and at most ${MAX_SIGNER_TIMEOUT} (default ${DEFAULT_SIGNER_TIMEOUT}), got ${shown(timeoutInput)}`,
      );
    }
    timeout = timeoutInput;
  }
  let maxInFlight = DEFAULT_MAX_SIGNATURES_IN_FLIGHT;
  if (inFlightInput !== undefined) {
    if (
      typeof inFlightInput !== "number" ||
      !Number.isSafeInteger(inFlightInput) ||
      inFlightInput < 1 ||
      inFlightInput > MAX_SIGNATURES_IN_FLIGHT
    ) {
      configurationError(
        `options.maxSignaturesInFlight must be a whole number from 1 to ${MAX_SIGNATURES_IN_FLIGHT} (default ${DEFAULT_MAX_SIGNATURES_IN_FLIGHT}), got ${shown(inFlightInput)}`,
      );
    }
    maxInFlight = inFlightInput;
  }
  return Object.freeze({
    algorithm,
    publicKey,
    maxMessageLength: maxMessageLength as number | undefined,
    sign: sign as Signer["sign"],
    target: value,
    timeout,
    maxInFlight,
    slots: { inFlight: 0 },
  });
}

/** The signer's public key, checked: a public ML-DSA JWK of the signer's algorithm, as `keySet` writes it. */
async function signerPublicKey(remote: RemoteSigner): Promise<PublicJwk> {
  const given = remote.publicKey;
  if (typeof given !== "object" || given === null) {
    return configurationError("options.signer.publicKey must be the signer's public JWK (an object)");
  }
  const secret = privateMember(given);
  if (secret !== undefined) {
    configurationError(
      `options.signer.publicKey contains private key material (${secret}); a signer states its public key only`,
    );
  }
  let key: PublicJwk | undefined;
  try {
    [key] = (await keySet([{ ...given } as PublicJwk])).keys;
  } catch (error) {
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `options.signer.publicKey is not a usable public JWK: ${error instanceof Error ? error.message : String(error)}`,
      "configuration",
      { cause: error },
    );
  }
  if (key === undefined) return configurationError("options.signer.publicKey is not a usable public JWK");
  if (key.alg !== remote.algorithm) {
    configurationError(
      `options.signer.algorithm is ${remote.algorithm}, but its publicKey is an ${key.alg} key; the alg of the tokens, ` +
        "the signer and its key must agree: fix the signer, or make it with the key it signs with",
    );
  }
  return key;
}

/**
 * Signs `claims` through the signer: the core builds the signing input as
 * `jwt.sign` would, the signer signs it within its time, and the token is
 * returned only if `jwt.verify` accepts it with the public key the signer
 * stated when the issuer was created.
 */
async function signRemotely(
  remote: RemoteSigner,
  publicKey: PublicJwk,
  claims: JwtClaims,
  issuer: string,
  audience: string | string[],
  expiresIn: number | undefined,
  currentDate: Date | undefined,
): Promise<string> {
  const now = epochSeconds(currentDate, "options.currentDate");
  const lifetime = expiresIn === undefined ? undefined : BigInt(integer(expiresIn, "options.expiresIn"));
  const { algorithm, message } = await prepareForSigner(publicKey, json(claims, "claims"), now, lifetime, "at+jwt");
  const signatureLength = signatureLengthOf(algorithm);
  if (signatureLength === undefined) {
    throw new LatticegateError(
      "ERR_INTERNAL",
      `latticegate's core prepared an ${algorithm} signature; please report it`,
      "internal",
    );
  }
  // The token's length, checked before anything leaves the process.
  const length = message.length + 1 + Math.ceil((signatureLength * 4) / 3);
  if (length > MAX_TOKEN_LENGTH) tooLarge(length, claims);
  if (remote.maxMessageLength !== undefined && message.length > remote.maxMessageLength) {
    const [largest, size] = largestClaim(claims);
    invalidArgument(
      `the token's signing input would be ${message.length} bytes, more than the ${remote.maxMessageLength} bytes the ` +
        `signer signs whole (its maxMessageLength), so nothing was sent to it; its largest claim is ${JSON.stringify(largest.slice(0, 64))} ` +
        `(about ${size} bytes of JSON): keep access tokens small, and put large data behind an identifier the API can look up`,
    );
  }
  const signature = await signWithin(remote, message.slice());
  if (signature.length !== signatureLength) {
    throw signatureInvalid(
      `it returned ${signature.length} bytes, and an ${algorithm} signature is ${signatureLength}`,
    );
  }
  const token = await finishSigned(algorithm, message, signature);
  try {
    await verifyJwt(token, publicKey, {
      algorithms: [publicKey.alg],
      issuer,
      audience,
      typ: "at+jwt",
      currentDate: new Date(Number(now) * 1000),
    });
  } catch (error) {
    if (error instanceof LatticegateError && error.code === "ERR_JWT_SIGNATURE_INVALID") {
      throw signatureInvalid(
        `its signature does not verify under the ${algorithm} public key with kid ${JSON.stringify(publicKey.kid)}`,
      );
    }
    throw new LatticegateError(
      "ERR_INTERNAL",
      `the issuer's own token failed its verification (${error instanceof Error ? error.message : String(error)}); ` +
        "this is a bug in latticegate, please report it; no token was issued",
      "internal",
      { cause: error },
    );
  }
  return token;
}

/**
 * The signer's signature of `message`, or `ERR_SIGNER_UNAVAILABLE` once `remote.timeout` seconds have passed,
 * or at once if `remote.maxInFlight` signatures are already waiting.
 */
async function signWithin(remote: RemoteSigner, message: Uint8Array): Promise<Uint8Array> {
  if (remote.slots.inFlight >= remote.maxInFlight) {
    throw unavailable(
      `${remote.maxInFlight} signatures are already waiting for the signer (maxSignaturesInFlight), so it was not asked for another`,
    );
  }
  remote.slots.inFlight++;
  const controller = new AbortController();
  const late = () => unavailable(`no answer within ${remote.timeout} s (signerTimeout)`);
  const due = performance.now() + remote.timeout * 1000;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const error = late();
      // The deadline first, so that a signer answering from its abort listener comes too late; then the
      // abort, whose listeners are the signer's: one that throws (synchronously, where a platform does) changes
      // nothing here.
      reject(error);
      try {
        controller.abort(error);
      } catch {
        // The signer's listener; the deadline has already passed.
      }
    }, remote.timeout * 1000);
  });
  const answer = (async () => remote.sign.call(remote.target, message, Object.freeze({ signal: controller.signal })))();
  // A signer that settles after the deadline settles for nobody: no unhandled rejection.
  answer.catch(() => undefined);
  let result: unknown;
  try {
    result = await Promise.race([answer, deadline]);
  } catch (error) {
    throw signerFailure(error);
  } finally {
    clearTimeout(timer);
    remote.slots.inFlight--;
  }
  // A signer that blocked the event loop past the deadline kept the timer from firing first: its answer is
  // discarded, as in Rust.
  if (performance.now() >= due) throw late();
  // A copy of a genuine Uint8Array (or a subclass, such as a Buffer): a Proxy, an array or anything else
  // is refused, and the signer cannot change the bytes after this point.
  let copy: Uint8Array;
  try {
    copy = Uint8Array.prototype.slice.call(result);
  } catch {
    throw signatureInvalid(`sign resolved to ${shown(result)}, not a Uint8Array`);
  }
  return copy;
}

/** The signer codes, and the kind each has. */
const SIGNER_KINDS: Readonly<Record<string, "unavailable" | "configuration">> = Object.freeze({
  ERR_SIGNER_UNAVAILABLE: "unavailable",
  ERR_SIGNER_REFUSED: "configuration",
  ERR_SIGNER_SIGNATURE_INVALID: "configuration",
});

/**
 * What a signer threw, as an error of the issuer: rebuilt from its code (one of the three signer codes, else
 * `ERR_SIGNER_UNAVAILABLE`) and its message cut to 300 characters (as in Rust) with control and non-ASCII characters
 * replaced, inside the issuer's own advice; no `cause` and no other property of the signer's error is kept
 * (a wrapped SDK error may carry ARNs, account and request identifiers). Reading the thrown value may
 * itself throw (a getter, a Proxy); that is caught too.
 */
function signerFailure(error: unknown): LatticegateError {
  let code: string | undefined;
  let what: string;
  try {
    const record = typeof error === "object" && error !== null ? (error as Record<string, unknown>) : undefined;
    const name = record?.name;
    const candidate = record?.code;
    if (name === "LatticegateError" && typeof candidate === "string" && Object.hasOwn(SIGNER_KINDS, candidate)) {
      code = candidate;
      what = clipped(String(record?.message));
    } else {
      const message = record === undefined ? String(error) : `${String(name)}: ${String(record.message)}`;
      what = `it threw ${clipped(message)}`;
    }
  } catch {
    what = "it threw an error that could not be read";
    code = undefined;
  }
  if (code === "ERR_SIGNER_REFUSED") return refused(what);
  if (code === "ERR_SIGNER_SIGNATURE_INVALID") return signatureInvalid(what);
  return unavailable(what);
}

function unavailable(what: string): LatticegateError {
  return new LatticegateError(
    "ERR_SIGNER_UNAVAILABLE",
    `the signer did not sign (${what}), so no token was issued; try again later (answer 503 with Retry-After). ` +
      "If it persists, check the signing service's health, the network path to it and its throttling limits, and signerTimeout",
    "unavailable",
  );
}

function signatureInvalid(what: string): LatticegateError {
  return new LatticegateError(
    "ERR_SIGNER_SIGNATURE_INVALID",
    `the signer's answer is not a signature by the public key it stated when the issuer was created (${what}), so no ` +
      "token was issued: check the key identifier and region the signer was made with, and that the key or alias was " +
      "not changed while this issuer runs (restart it after a change, publishing the new key first); if both are right, " +
      "treat the signing path as faulty or tampered with and stop issuing until it is understood",
    "configuration",
  );
}

function refused(what: string): LatticegateError {
  return new LatticegateError(
    "ERR_SIGNER_REFUSED",
    `the signing service refused to sign (${what}), so no token was issued, and trying again will not help: check ` +
      "that the key exists, is enabled and is not pending deletion, that this service may sign with it, and that it " +
      "is an ML-DSA signing key; if it was disabled on purpose, switch the issuer to its successor",
    "configuration",
  );
}

/** At most 300 characters of `text`, with control and non-ASCII characters replaced, for a message. */
function clipped(text: string): string {
  let out = "";
  for (const char of text.slice(0, 300)) {
    const code = char.charCodeAt(0);
    out += code >= 0x20 && code <= 0x7e ? char : "?";
  }
  return out;
}

/** A short description of a value for a message: never its contents beyond a type or a short string. */
function shown(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(clipped(value).slice(0, 64));
  if (value === null) return "null";
  if (Array.isArray(value)) return "an array";
  if (value instanceof Uint8Array) return "a byte array";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return `a ${typeof value}`;
}
