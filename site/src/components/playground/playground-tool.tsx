import { ArrowUpIcon } from "lucide-react";
import { type ChangeEvent, useId, useMemo, useRef, useState } from "react";
import { buttonVariants } from "~/components/ui/button";
import type { PlaygroundView } from "~/content/playground";
import { type LimitRow, limitsFor } from "~/lib/playground/budget";
import { type Decoded, decodeToken, describeAlgorithm } from "~/lib/playground/decode";
import { asPackageError, latticegate, type PackageError, startLoading, useEngineStatus } from "~/lib/playground/engine";
import { type FetchedKeys, fetchJwks, readKeys } from "~/lib/playground/jwks";
import { refusalMessage, secretInText } from "~/lib/playground/secrets";
import { timeClaims, useNow } from "~/lib/playground/time";
import { cn } from "~/lib/utils";
import {
  bytes,
  FieldLabel,
  Hint,
  inputClass,
  JsonBlock,
  LimitsTable,
  PackageFailure,
  Problem,
  Step,
  textareaClass,
  Verdict,
} from "./parts";
import { StepIntro } from "./playground-text";
import "./playground.css";

const ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
type MlDsa = (typeof ML_DSA)[number];

type Limits = { token: string; rows: LimitRow[] } | { token: string; failed: true };

type Verification =
  | { state: "idle" }
  | { state: "running" }
  | { state: "missing"; message: string }
  | { state: "verified"; token: string; algorithm: string; keyId: string | null; issuer: string }
  | { state: "failed"; token: string; error: PackageError };

type Fetched = { url: string; state: "fetching" } | { url: string; state: "done"; result: FetchedKeys };

type Made = {
  algorithm: MlDsa;
  token: string;
  publicJwk: string;
  privateJwk: string;
  publicKeyBytes: number;
  signatureBytes: number;
};

/** The claims of a sample token: what a typical access token carries. */
const SAMPLE_CLAIMS = { iss: "https://issuer.example", sub: "user-123", aud: "orders-api", scope: "orders:read" };

const audienceText = (aud: unknown) =>
  typeof aud === "string" ? aud : Array.isArray(aud) ? aud.filter((item) => typeof item === "string").join(", ") : "";

/** The fields of a text input that keep what is typed out of spellcheck services, autofill and history. */
const PRIVATE_FIELD = {
  autoComplete: "off",
  autoCorrect: "off",
  autoCapitalize: "off",
  spellCheck: false,
  "data-1p-ignore": "",
  "data-lpignore": "true",
} as const;

/**
 * The three tools: read a token, verify it, make a throwaway one. Everything
 * runs in this page with the npm package (src/lib/playground/engine.ts);
 * what is pasted stays in React state and is never written to the address,
 * storage or the console. The headings and framing text of each step come
 * from src/content/playground.ts, through the route's loader.
 */
export const PlaygroundTool = ({ steps }: { steps: PlaygroundView["steps"] }) => {
  const ids = useId();
  const step = (id: string) => steps.find((item) => item.id === id) ?? { id, title: id, html: "" };
  const engine = useEngineStatus();
  const now = useNow();

  // ------------------------------------------------------------ token ---
  const [tokenText, setTokenText] = useState("");
  const [tokenRefusal, setTokenRefusal] = useState<string>();
  const decoded = useMemo(() => (tokenText.trim() === "" ? undefined : decodeToken(tokenText)), [tokenText]);
  const token: Decoded | undefined = decoded?.ok ? decoded.value : undefined;
  const [limits, setLimits] = useState<Limits>();
  const latestToken = useRef("");
  const tokenField = useRef<HTMLTextAreaElement>(null);

  // ----------------------------------------------------------- verify ---
  const [keyMode, setKeyMode] = useState<"paste" | "fetch">("paste");
  const [keyText, setKeyText] = useState("");
  const [keyRefusal, setKeyRefusal] = useState<string>();
  const [jwksUrl, setJwksUrl] = useState("");
  const [fetched, setFetched] = useState<Fetched>();
  const [issuer, setIssuer] = useState("");
  const [audience, setAudience] = useState("");
  const [edited, setEdited] = useState({ issuer: false, audience: false });
  const [algorithms, setAlgorithms] = useState<MlDsa[]>([...ML_DSA]);
  const [verification, setVerification] = useState<Verification>({ state: "idle" });

  // ------------------------------------------------------------- make ---
  const [makeAlgorithm, setMakeAlgorithm] = useState<MlDsa>("ML-DSA-65");
  const [made, setMade] = useState<Made>();
  const [making, setMaking] = useState<"idle" | "running" | { failed: PackageError }>("idle");
  const [showPrivate, setShowPrivate] = useState(false);

  const verified = verification.state === "verified" && token !== undefined && verification.token === token.token;
  const algorithm = token ? describeAlgorithm(token.header.alg) : undefined;
  const times = token ? timeClaims(token.claims, now) : undefined;
  const tokenLimits = limits && token && limits.token === token.token ? limits : undefined;

  const measure = (value: Decoded) => {
    latestToken.current = value.token;
    limitsFor(value.bytes, value.parts.claims).then(
      (rows) => {
        if (latestToken.current === value.token) setLimits({ token: value.token, rows });
      },
      () => {
        if (latestToken.current === value.token) setLimits({ token: value.token, failed: true });
      },
    );
  };

  /** Takes a token's text; `fill` sets the issuer and audience from it even if they were edited. */
  const takeToken = (text: string, fill = false) => {
    setVerification({ state: "idle" });
    const refusal = secretInText(text);
    if (refusal) {
      setTokenText("");
      setTokenRefusal(refusalMessage(refusal));
      latestToken.current = "";
      return;
    }
    setTokenRefusal(undefined);
    setTokenText(text);
    const result = text.trim() === "" ? undefined : decodeToken(text);
    if (!result?.ok) {
      latestToken.current = "";
      return;
    }
    const { claims } = result.value;
    if (fill || !edited.issuer) setIssuer(typeof claims.iss === "string" ? claims.iss : "");
    if (fill || !edited.audience) setAudience(audienceText(claims.aud));
    if (fill) setEdited({ issuer: false, audience: false });
    measure(result.value);
  };

  const takeKey = (text: string) => {
    setVerification({ state: "idle" });
    const refusal = secretInText(text);
    if (refusal) {
      setKeyText("");
      setKeyRefusal(refusalMessage(refusal));
      return;
    }
    setKeyRefusal(undefined);
    setKeyText(text);
  };

  const fetchKeys = async () => {
    const url = jwksUrl.trim();
    setVerification({ state: "idle" });
    setFetched({ url, state: "fetching" });
    const result = await fetchJwks(url);
    setFetched({ url, state: "done", result });
  };

  const fetchedKeys = fetched?.state === "done" && fetched.url === jwksUrl.trim() ? fetched.result : undefined;

  const verify = async () => {
    const missing = (message: string) => setVerification({ state: "missing", message });
    if (!token) return missing("Paste a token in step 1 first.");
    let keys: string;
    if (keyMode === "paste") {
      if (keyText.trim() === "") return missing("Paste the issuer’s public key: a JWK, or its JWK Set.");
      const read = readKeys(keyText);
      if (!read.ok) return missing(read.problem);
      keys = keyText;
    } else {
      if (!fetchedKeys) return missing("Fetch the JWK Set first: the playground sends that request only when you ask.");
      if (!fetchedKeys.ok) return missing(fetchedKeys.problem);
      keys = fetchedKeys.text;
    }
    const audiences = audience
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
    if (issuer.trim() === "") return missing("Enter the issuer you trust: the iss its tokens carry.");
    if (audiences.length === 0) return missing("Enter the audience: the name of the service the token is for.");
    if (algorithms.length === 0) return missing("Accept at least one algorithm.");
    setVerification({ state: "running" });
    try {
      const lg = await latticegate();
      const result = await lg.jwt.verify(token.token, keys, {
        algorithms,
        issuer: issuer.trim(),
        audience: audiences.length === 1 ? (audiences[0] as string) : audiences,
      });
      setVerification({
        state: "verified",
        token: token.token,
        algorithm: result.algorithm,
        keyId: result.keyId,
        issuer: result.issuer,
      });
    } catch (error) {
      setVerification({ state: "failed", token: token.token, error: asPackageError(error) });
    }
  };

  const make = async () => {
    setMaking("running");
    setShowPrivate(false);
    try {
      const lg = await latticegate();
      const privateJwk = await lg.jwk.generate(makeAlgorithm);
      const publicJwk = await lg.jwk.toPublic(privateJwk);
      const sample = await lg.jwt.sign(SAMPLE_CLAIMS, privateJwk);
      const sizes = lg.mldsa.sizes[makeAlgorithm];
      const publicText = JSON.stringify(publicJwk, null, 2);
      setMade({
        algorithm: makeAlgorithm,
        token: sample,
        publicJwk: publicText,
        privateJwk: JSON.stringify(privateJwk, null, 2),
        publicKeyBytes: sizes.publicKey,
        signatureBytes: sizes.signature,
      });
      setMaking("idle");
      // Steps 1 and 2 take the new token and its key, as step 3 says.
      takeToken(sample, true);
      setKeyMode("paste");
      setKeyRefusal(undefined);
      setKeyText(publicText);
    } catch (error) {
      setMaking({ failed: asPackageError(error) });
    }
  };

  const onAlgorithm = (event: ChangeEvent<HTMLInputElement>) => {
    const value = event.target.value as MlDsa;
    const accepted = event.target.checked;
    setVerification({ state: "idle" });
    setAlgorithms((current) =>
      accepted
        ? ML_DSA.filter((item) => item === value || current.includes(item))
        : current.filter((item) => item !== value),
    );
  };

  const goToToken = () => {
    tokenField.current?.focus();
    tokenField.current?.scrollIntoView({ block: "center" });
  };

  const field = (name: string) => `${ids}-${name}`;

  return (
    <div ref={startLoading} className="playground-tool">
      <div className="mx-auto max-w-[90rem] px-4 pb-12 sm:px-6 lg:px-8">
        <p className="playground-needs-js playground-status" role="status" aria-live="polite">
          <span className="playground-dot" data-state={engine.state} aria-hidden="true" />
          {engine.state === "ready"
            ? `Ready: latticegate ${engine.version} runs in this page. The tools work without the network from here.`
            : engine.state === "failed"
              ? engine.message
              : "Loading the WebAssembly module…"}
        </p>
      </div>

      {/* ------------------------------------------------------ 1. read --- */}
      <Step id="read" intro={<StepIntro step={step("read")} />}>
        <FieldLabel htmlFor={field("token")}>Token</FieldLabel>
        <textarea
          ref={tokenField}
          id={field("token")}
          value={tokenText}
          onChange={(event) => takeToken(event.target.value)}
          rows={5}
          placeholder="eyJhbGciOiJNTC1EU0EtNjUi…"
          aria-describedby={`${field("token-hint")} ${field("token-state")}`}
          aria-invalid={decoded !== undefined && !decoded.ok}
          className={textareaClass("playground-mono")}
          {...PRIVATE_FIELD}
        />
        <Hint id={field("token-hint")}>
          A token works like a password while it is valid: paste one that has expired, or one you can revoke. No
          post-quantum token at hand?{" "}
          <a className="link" href="#make">
            Make a throwaway one in step 3
          </a>
          .
        </Hint>

        <div id={field("token-state")} aria-live="polite" className="mt-6">
          {tokenRefusal ? <Problem>{tokenRefusal}</Problem> : null}
          {decoded && !decoded.ok ? <Problem>{decoded.problem}</Problem> : null}
          {token && algorithm ? (
            <p className="playground-summary">
              <span className="font-mono">{String(token.header.alg ?? "no alg")}</span>
              <span>{algorithm.label}</span>
              <span>{bytes(token.bytes)}</span>
              <span className="font-semibold">{verified ? "Verified in step 2" : "Not verified"}</span>
            </p>
          ) : null}
        </div>

        {token && algorithm && times ? (
          <div className="mt-6 flex flex-col gap-10">
            {token.notes.map((note) => (
              <p key={note} className="text-[0.875rem] text-muted-foreground">
                {note}
              </p>
            ))}
            <dl className="playground-facts">
              <div>
                <dt>Algorithm</dt>
                <dd>
                  <span className="playground-kind" data-kind={algorithm.kind}>
                    {algorithm.label}
                  </span>{" "}
                  {algorithm.line}
                </dd>
              </div>
              {times.rows.map((row) => (
                <div key={row.name}>
                  <dt>
                    {row.label} <code className="font-mono text-[0.8125rem] font-normal">{row.name}</code>
                  </dt>
                  <dd>
                    <span className="font-semibold">{row.words}</span>
                    <span className="block text-[0.875rem] text-muted-foreground">
                      <time dateTime={new Date(row.seconds * 1000).toISOString()}>{row.date}</time>
                      <span className="font-mono"> · {row.seconds}</span>
                    </span>
                  </dd>
                </div>
              ))}
              {times.problems.map((problem) => (
                <div key={problem}>
                  <dt>Times</dt>
                  <dd>{problem}</dd>
                </div>
              ))}
              <div>
                <dt>Size</dt>
                <dd>
                  <span className="font-semibold">{bytes(token.bytes)}</span>
                  <span className="block text-[0.875rem] text-muted-foreground">
                    Decoded: header {bytes(token.parts.header)}, claims {bytes(token.parts.claims)}, signature{" "}
                    {bytes(token.parts.signature)}
                  </span>
                </dd>
              </div>
            </dl>

            <div className="playground-json-pair">
              <JsonBlock label="Header" value={token.header} state={verified ? "verified" : "not verified"} />
              <JsonBlock label="Claims" value={token.claims} state={verified ? "verified" : "not verified"} />
            </div>

            <div>
              <h3 className="text-[1.0625rem] font-semibold">Where it fits</h3>
              <Hint className="mt-1">
                The package’s own table of documented limits, through{" "}
                <code className="inline-code">policy.tokenBudget</code>. Each limit links to its documentation.
              </Hint>
              <div className="mt-4">
                {tokenLimits && "rows" in tokenLimits ? (
                  <LimitsTable rows={tokenLimits.rows} />
                ) : tokenLimits ? (
                  <Problem>
                    The size checks could not run: the package did not load. Reload the page to try again.
                  </Problem>
                ) : (
                  <p className="text-[0.9375rem] text-muted-foreground">Checking the limits…</p>
                )}
              </div>
            </div>
          </div>
        ) : null}
      </Step>

      {/* ---------------------------------------------------- 2. verify --- */}
      <Step id="verify" intro={<StepIntro step={step("verify")} />}>
        <fieldset>
          <legend className="mb-2.5 text-[0.9375rem] font-semibold">Public key</legend>
          <div className="flex flex-wrap gap-2">
            {(
              [
                ["paste", "Paste a key"],
                ["fetch", "Fetch a JWK Set"],
              ] as const
            ).map(([value, label]) => (
              <label key={value} className="stack-option">
                <input
                  type="radio"
                  name={field("key-mode")}
                  value={value}
                  checked={keyMode === value}
                  onChange={() => {
                    setKeyMode(value);
                    setVerification({ state: "idle" });
                  }}
                  className="sr-only"
                />
                {label}
              </label>
            ))}
          </div>
        </fieldset>

        {keyMode === "paste" ? (
          <div className="mt-6">
            <FieldLabel htmlFor={field("key")}>Public JWK or JWK Set</FieldLabel>
            <textarea
              id={field("key")}
              value={keyText}
              onChange={(event) => takeKey(event.target.value)}
              rows={5}
              placeholder='{"kty":"AKP","alg":"ML-DSA-65","pub":"…"}'
              aria-describedby={`${field("key-hint")} ${field("key-state")}`}
              className={textareaClass("playground-mono")}
              {...PRIVATE_FIELD}
            />
            <Hint id={field("key-hint")}>
              Public keys only. A private key (a JWK with <code className="inline-code">priv</code> or{" "}
              <code className="inline-code">d</code>, or a PEM private key) is refused.
            </Hint>
            <div id={field("key-state")} aria-live="polite">
              {keyRefusal ? (
                <div className="mt-3">
                  <Problem>{keyRefusal}</Problem>
                </div>
              ) : null}
            </div>
          </div>
        ) : (
          <div className="mt-6">
            <FieldLabel htmlFor={field("jwks")}>JWK Set address</FieldLabel>
            <div className="flex flex-wrap gap-2">
              <input
                id={field("jwks")}
                type="url"
                inputMode="url"
                value={jwksUrl}
                onChange={(event) => {
                  setJwksUrl(event.target.value);
                  setVerification({ state: "idle" });
                }}
                placeholder="https://issuer.example/.well-known/jwks.json"
                aria-describedby={`${field("jwks-hint")} ${field("jwks-state")}`}
                className={inputClass("playground-address h-10 font-mono text-[0.875rem]")}
                {...PRIVATE_FIELD}
              />
              <button
                type="button"
                onClick={fetchKeys}
                disabled={fetched?.state === "fetching"}
                className={cn(buttonVariants({ variant: "outline", size: "lg" }), "px-4 text-[0.9375rem]")}
              >
                Fetch
              </button>
            </div>
            <Hint id={field("jwks-hint")}>
              Pressing Fetch sends one request from your browser to this address, and to no one else. It carries nothing
              you pasted; the server sees your IP address and that the request comes from latticegate.dev. The server
              must allow other sites to read the set (CORS).
            </Hint>
            <div id={field("jwks-state")} aria-live="polite" className="mt-3">
              {fetched?.state === "fetching" ? (
                <p className="text-[0.9375rem] text-muted-foreground">Fetching…</p>
              ) : fetchedKeys && !fetchedKeys.ok ? (
                <Problem>{fetchedKeys.problem}</Problem>
              ) : fetchedKeys?.ok ? (
                <p className="text-[0.9375rem]">
                  Fetched {fetchedKeys.keys.length} key{fetchedKeys.keys.length === 1 ? "" : "s"}:{" "}
                  {fetchedKeys.keys
                    .map((key) =>
                      [key.alg || key.kty || "unknown type", key.kid && `kid ${key.kid}`].filter(Boolean).join(", "),
                    )
                    .join("; ")}
                  .
                </p>
              ) : null}
            </div>
          </div>
        )}

        <div className="mt-8 grid gap-6 md:grid-cols-2">
          <div>
            <FieldLabel htmlFor={field("issuer")}>Issuer</FieldLabel>
            <input
              id={field("issuer")}
              value={issuer}
              onChange={(event) => {
                setIssuer(event.target.value);
                setEdited((current) => ({ ...current, issuer: true }));
                setVerification({ state: "idle" });
              }}
              aria-describedby={field("trust-hint")}
              className={inputClass("h-10 font-mono text-[0.875rem]")}
              {...PRIVATE_FIELD}
            />
          </div>
          <div>
            <FieldLabel htmlFor={field("audience")}>Audience</FieldLabel>
            <input
              id={field("audience")}
              value={audience}
              onChange={(event) => {
                setAudience(event.target.value);
                setEdited((current) => ({ ...current, audience: true }));
                setVerification({ state: "idle" });
              }}
              aria-describedby={field("trust-hint")}
              className={inputClass("h-10 font-mono text-[0.875rem]")}
              {...PRIVATE_FIELD}
            />
          </div>
        </div>
        <Hint id={field("trust-hint")}>
          Filled in from the token so that you can try it; separate several audiences with commas. A real verifier never
          does this: it takes the issuer, the audience and the algorithms from its own configuration.
        </Hint>

        <fieldset className="mt-6">
          <legend className="mb-2.5 text-[0.9375rem] font-semibold">Algorithms you accept</legend>
          <div className="flex flex-wrap gap-2">
            {ML_DSA.map((name) => (
              <label key={name} className="stack-option playground-check font-mono text-[0.875rem]">
                <input
                  type="checkbox"
                  value={name}
                  checked={algorithms.includes(name)}
                  onChange={onAlgorithm}
                  className="sr-only"
                />
                {name}
              </label>
            ))}
          </div>
        </fieldset>

        <div className="mt-8">
          <button
            type="button"
            onClick={verify}
            disabled={verification.state === "running"}
            className={cn(buttonVariants({ size: "lg" }), "h-11 px-5 text-[0.9375rem]")}
          >
            Verify
          </button>
        </div>

        <div aria-live="polite" className="mt-6">
          {verification.state === "running" ? (
            <p className="text-[0.9375rem] text-muted-foreground">Verifying…</p>
          ) : verification.state === "missing" ? (
            <Problem>{verification.message}</Problem>
          ) : verification.state === "verified" && verified ? (
            <Verdict ok title="Verified">
              <p className="playground-message mt-1">
                <code className="inline-code">jwt.verify</code> accepted the token: an {verification.algorithm}{" "}
                signature by{" "}
                {verification.keyId ? (
                  <>
                    the key <code className="inline-code">{verification.keyId}</code>
                  </>
                ) : (
                  "the key you gave"
                )}
                , from <code className="inline-code">{verification.issuer}</code>, for this audience, and within its
                times. The header and claims in step 1 are now verified.
              </p>
            </Verdict>
          ) : verification.state === "failed" && token && verification.token === token.token ? (
            <Verdict ok={false} title="Not verified">
              <PackageFailure error={verification.error} />
            </Verdict>
          ) : null}
        </div>
      </Step>

      {/* ------------------------------------------------------ 3. make --- */}
      <Step id="make" intro={<StepIntro step={step("make")} />}>
        <fieldset>
          <legend className="mb-2.5 text-[0.9375rem] font-semibold">Parameter set</legend>
          <div className="flex flex-wrap gap-2">
            {ML_DSA.map((name) => (
              <label key={name} className="stack-option font-mono text-[0.875rem]">
                <input
                  type="radio"
                  name={field("make")}
                  value={name}
                  checked={makeAlgorithm === name}
                  onChange={() => setMakeAlgorithm(name)}
                  className="sr-only"
                />
                {name}
              </label>
            ))}
          </div>
        </fieldset>
        <div className="mt-6">
          <button
            type="button"
            onClick={make}
            disabled={making === "running"}
            className={cn(buttonVariants({ size: "lg" }), "h-11 px-5 text-[0.9375rem]")}
          >
            Make a key and a token
          </button>
          <Hint>Making one replaces the token in step 1 and the key in step 2.</Hint>
        </div>

        <div aria-live="polite" className="mt-6">
          {making === "running" ? <p className="text-[0.9375rem] text-muted-foreground">Making…</p> : null}
          {typeof making === "object" ? (
            <Verdict ok={false} title="Could not make a key">
              <PackageFailure error={making.failed} />
            </Verdict>
          ) : null}
          {made && making === "idle" ? (
            <div className="flex flex-col gap-6">
              <p className="playground-message">
                Made an {made.algorithm} key and a token in this page. The token is in step 1 and its public key in step
                2.
              </p>
              <table className="ledger playground-sizes">
                <caption className="sr-only">Sizes of the throwaway {made.algorithm} key and token</caption>
                <tbody>
                  <tr>
                    <th scope="row">Public key</th>
                    <td className="text-right font-mono">{bytes(made.publicKeyBytes)}</td>
                  </tr>
                  <tr>
                    <th scope="row">Public key as a JWK</th>
                    <td className="text-right font-mono">{bytes(made.publicJwk.replace(/\s+/g, "").length)}</td>
                  </tr>
                  <tr>
                    <th scope="row">Signature</th>
                    <td className="text-right font-mono">{bytes(made.signatureBytes)}</td>
                  </tr>
                  <tr>
                    <th scope="row">Token</th>
                    <td className="text-right font-mono">{bytes(made.token.length)}</td>
                  </tr>
                </tbody>
              </table>
              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={goToToken}
                  className={cn(buttonVariants({ variant: "outline", size: "lg" }), "gap-2 px-4 text-[0.9375rem]")}
                >
                  <ArrowUpIcon aria-hidden="true" className="size-4" />
                  Read it in step 1
                </button>
                <button
                  type="button"
                  aria-expanded={showPrivate}
                  aria-controls={field("private")}
                  onClick={() => setShowPrivate((shown) => !shown)}
                  className={cn(buttonVariants({ variant: "outline", size: "lg" }), "px-4 text-[0.9375rem]")}
                >
                  {showPrivate ? "Hide the private key" : "Show the private key"}
                </button>
              </div>
              <div id={field("private")}>
                {showPrivate ? (
                  <figure className="playground-json playground-throwaway min-w-0">
                    <figcaption>
                      <span className="font-semibold text-foreground">
                        Throwaway: made in this page, never use it for anything real
                      </span>
                    </figcaption>
                    {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a region that may scroll must be reachable from the keyboard (WCAG 2.1.1) */}
                    <pre tabIndex={0}>
                      <code>{made.privateJwk}</code>
                    </pre>
                  </figure>
                ) : null}
              </div>
            </div>
          ) : null}
        </div>
      </Step>
    </div>
  );
};
