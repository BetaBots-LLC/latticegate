import { useMutation, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { probeService } from "~/functions";
import { overviewQuery } from "~/queries";
import type { Overview } from "~/server/app.server";
import type { DecisionCell, ProfileView } from "~/server/policy.server";

export const Route = createFileRoute("/")({
  loader: ({ context }) => context.queryClient.ensureQueryData(overviewQuery),
  headers: () => ({ "Cache-Control": "private, no-store" }),
  component: () => <Page />,
});

const fmt = (n: number) => n.toLocaleString("en-US");

/** A same-origin call; the browser attaches the HttpOnly session cookie by itself. */
const http = async (method: "GET" | "POST", path: string) => {
  const response = await fetch(path, { method, headers: { accept: "application/json" } });
  return { method, path, status: response.status, body: (await response.json().catch(() => null)) as unknown };
};

const Page = () => {
  const { data } = useSuspenseQuery(overviewQuery);
  return (
    <main>
      <header>
        <h1>Post-quantum sign-in, the backend-for-frontend way</h1>
        <p>
          This page signs you in with an <strong>{data.issuer.algorithm}</strong> token (FIPS 204, as a JWT per RFC
          9964) under the <code>{data.profile.name}</code> policy profile, and shows every value on the way.
        </p>
        <aside className="callout warning">
          <strong>Teaching example, not a production template.</strong> Sessions live in this process's memory; the
          signing key is a demo key{data.issuer.keySource === "generated" ? " made at start-up" : ""}; latticegate{" "}
          {data.library.version} is {data.library.maturity} and not FIPS 140-3 validated. Its WebAssembly build makes no
          timing guarantee.
        </aside>
      </header>
      <IssuerStep data={data} />
      <SignInStep data={data} />
      <ApiStep signedIn={data.session !== null} />
      <ProfileStep profile={data.profile} />
      <BrowserStep data={data} />
    </main>
  );
};

type Data = Overview;

const Step = ({ n, title, children }: { n: number; title: string; children: ReactNode }) => (
  <section>
    <h2>
      <span className="n">{n}</span> {title}
    </h2>
    {children}
  </section>
);

const IssuerStep = ({ data }: { data: Data }) => (
  <Step n={1} title="The issuer and its JWK Set">
    <p>
      At start-up the server{" "}
      {data.issuer.keySource === "generated"
        ? "drew a 32-byte seed from the operating system and derived an ML-DSA key pair from it"
        : "loaded its private JWK from ISSUER_PRIVATE_JWK"}
      . The seed is the private key (RFC 9964 <code>priv</code>); it never leaves the server.{" "}
      {data.issuer.keySource === "generated" &&
        "In a real deployment it comes from a secret store (ISSUER_PRIVATE_JWK), so that restarts and replicas share one key."}
    </p>
    <dl>
      <dt>Algorithm</dt>
      <dd>
        {data.issuer.algorithm} (the <code>{data.profile.name}</code> profile's default for new signing keys)
      </dd>
      <dt>Key ID</dt>
      <dd>
        <code>{data.issuer.keyId}</code> (the RFC 9964 thumbprint)
      </dd>
      <dt>Public key</dt>
      <dd>{fmt(data.issuer.publicKeyBytes)} bytes</dd>
      <dt>Issuer</dt>
      <dd>
        <code>{data.issuer.issuer}</code>
      </dd>
      <dt>JWK Set</dt>
      <dd>
        <a href="/.well-known/jwks.json">/.well-known/jwks.json</a> ({fmt(data.issuer.jwksBytes)} bytes, one{" "}
        <code>AKP</code> key)
      </dd>
    </dl>
  </Step>
);

const SignInStep = ({ data }: { data: Data }) => {
  const queryClient = useQueryClient();
  const refresh = () => queryClient.invalidateQueries({ queryKey: overviewQuery.queryKey });
  const signIn = useMutation({ mutationFn: () => http("POST", "/auth/sign-in"), onSuccess: refresh });
  const signOut = useMutation({ mutationFn: () => http("POST", "/auth/sign-out"), onSuccess: refresh });
  const session = data.session;
  const cookieLimit = session?.budget.findings.find(
    (f) => f.source.type === "limit" && f.source.id === "cookie-rfc6265",
  );
  const failed = [signIn.data, signOut.data].find((r) => r !== undefined && r.status !== 200);

  return (
    <Step n={2} title="Sign in: the token stays on the server">
      <p>
        The demo button stands in for a real login. The server signs an access token, stores it in a server-side
        session, and gives the browser only an opaque reference to that session.
      </p>
      <div className="actions">
        <button type="button" onClick={() => signIn.mutate()} disabled={signIn.isPending}>
          {session ? "Sign in again" : "Sign in as demo-user"}
        </button>
        {session && (
          <button type="button" className="secondary" onClick={() => signOut.mutate()} disabled={signOut.isPending}>
            Sign out
          </button>
        )}
      </div>
      {failed && <Json value={failed} />}
      {session && (
        <>
          <table>
            <thead>
              <tr>
                <th />
                <th>Where it lives</th>
                <th className="num">Bytes</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th>
                  Cookie <code>{session.cookie.name}</code>
                </th>
                <td>
                  Browser. <code>{session.cookie.attributes}</code>: scripts cannot read it, browsers send it only over
                  HTTPS (with an exception for <code>localhost</code>), and cross-site POSTs and embedded requests do
                  not carry it. An HMAC-SHA-256 tag makes it unforgeable.
                </td>
                <td className="num">{fmt(session.cookie.valueBytes)}</td>
              </tr>
              <tr>
                <th>
                  {String(session.token.header.alg)} token (<code>{String(session.token.header.typ)}</code>)
                </th>
                <td>
                  Server-side session only. <code>{session.token.preview}</code>
                </td>
                <td className="num">{fmt(session.token.bytes)}</td>
              </tr>
              {cookieLimit && (
                <tr className="limit">
                  <th>Cookie limit</th>
                  <td>
                    {cookieLimit.component}. <a href={cookieLimit.url ?? undefined}>RFC 6265, Section 6.1</a>
                  </td>
                  <td className="num">{fmt(cookieLimit.limitBytes ?? 0)}</td>
                </tr>
              )}
            </tbody>
          </table>
          <p>
            <code>
              policy.tokenBudget("{data.profile.name}", {'{ claims, transport: "cookie" }'})
            </code>{" "}
            says: <strong>{session.budget.fits ? "it would fit" : "it does not fit"}</strong>
            {session.budget.worst &&
              ` (worst case under this profile: ${session.budget.worst.algorithm}, ${fmt(session.budget.worst.tokenBytes)} bytes)`}
            .
          </p>
          <ul>
            {session.budget.findings.map((f) => (
              <li key={`${f.component}-${f.algorithm}`} className={f.severity}>
                <strong>{f.severity === "error" ? "Breaks" : "Slower"}:</strong> {f.explanation}
              </li>
            ))}
          </ul>
          <details>
            <summary>Token header and claims (decoded on the server, for display)</summary>
            <Json value={{ header: session.token.header, claims: session.token.claims }} />
          </details>
        </>
      )}
    </Step>
  );
};

type ApiTarget =
  | { kind: "http"; label: string; path: string }
  | { kind: "probe"; label: string; variant: "tampered" | "wrong-audience" | "no-token" };

const API_TARGETS: readonly ApiTarget[] = [
  { kind: "http", label: "GET /api/me (session cookie)", path: "/api/me" },
  { kind: "http", label: "GET /api/me/orders (session → bearer token → service)", path: "/api/me/orders" },
  { kind: "probe", label: "Send the service a tampered token", variant: "tampered" },
  { kind: "probe", label: "Send a token for another audience", variant: "wrong-audience" },
  { kind: "probe", label: "Send no token", variant: "no-token" },
];

const ApiStep = ({ signedIn }: { signedIn: boolean }) => {
  const call = useMutation({
    mutationFn: async (target: ApiTarget) =>
      target.kind === "http"
        ? http("GET", target.path)
        : {
            variant: target.variant,
            result:
              (await probeService({ data: target.variant })) ?? "Sign in first (step 2): the probe uses your session.",
          },
  });
  return (
    <Step n={3} title="Two ways to authenticate an API call">
      <p>
        <strong>Browser → your backend:</strong> by the session cookie. <code>/api/me</code> looks the session up; no
        token crosses the network. <strong>Backend → another service:</strong> by the token. <code>/api/me/orders</code>{" "}
        takes the session's token and calls <code>/api/orders</code> with <code>Authorization: Bearer</code>. That
        service's middleware (<code>requireAuth</code> from <code>latticegate/tanstack-start</code>) fetches the JWK Set
        and verifies the token with an explicit algorithm allow-list, issuer, audience <code>orders-api</code> and type{" "}
        <code>at+jwt</code>. A refused request learns only <code>invalid_token</code>; the reason goes to the service's
        log, shown here as <code>serviceLog</code>.
      </p>
      <div className="actions">
        {API_TARGETS.map((target) => (
          <button
            type="button"
            key={target.label}
            className={target.kind === "probe" ? "secondary" : undefined}
            onClick={() => call.mutate(target)}
            disabled={call.isPending}
          >
            {target.label}
          </button>
        ))}
      </div>
      {!signedIn && <p className="hint">Sign in first, or watch these calls be refused with 401.</p>}
      {call.variables && <p className="hint">{call.variables.label}</p>}
      {call.data !== undefined && <Json value={call.data} />}
      {call.error && <Json value={{ error: String(call.error) }} />}
    </Step>
  );
};

const decisionText = (cell: DecisionCell | undefined) =>
  cell === undefined
    ? ""
    : cell.decision === "deprecated" && cell.until
      ? `deprecated (until ${cell.until})`
      : cell.decision;

const ProfileStep = ({ profile }: { profile: ProfileView }) => (
  <Step n={4} title="The migration switch: policy profiles">
    <p>
      <code>LATTICEGATE_PROFILE={profile.name}</code>: <strong>{profile.title}</strong> ({profile.status}). The issuer
      signs with <strong>{profile.signingAlgorithm}</strong>; the orders service accepts{" "}
      <code>{JSON.stringify(profile.verifierAccepts)}</code>. Cookies may carry: {profile.cookieRule}.
    </p>
    {profile.cookieRule !== "opaque reference only" && (
      <aside className="callout">
        This profile tolerates signed tokens in cookies so that existing cookie-based tokens keep working during the
        migration. An ML-DSA token does not fit in a cookie anyway (step 2), and this example keeps it on the server
        under every profile: the browser only ever holds the opaque session reference.
      </aside>
    )}
    {profile.policyAcceptsToday.length > profile.verifierAccepts.length && (
      <aside className="callout">
        This profile still lets a verifier accept quantum-vulnerable signatures (
        {profile.policyAcceptsToday.filter((a) => !a.startsWith("ML-DSA")).join(", ")}) so that tokens your current
        issuer makes keep working during the migration. This example's verifier does not: the npm package verifies
        ML-DSA only. The Rust crate <code>latticegate-jose</code> has them behind its off-by-default{" "}
        <code>classical</code> feature, and reports them as quantum-vulnerable.
      </aside>
    )}
    <div className="scroll">
      <table className="policy">
        <thead>
          <tr>
            <th rowSpan={2}>Algorithm</th>
            <th rowSpan={2}>Quantum</th>
            {profile.dates.map((date, i) => (
              <th colSpan={2} key={date}>
                {i === 0 ? `Today (${date})` : `From ${date}`}
              </th>
            ))}
          </tr>
          <tr>{profile.dates.map((date) => [<th key={`${date}-s`}>sign</th>, <th key={`${date}-v`}>verify</th>])}</tr>
        </thead>
        <tbody>
          {profile.rows.map((row) => (
            <tr key={row.algorithm}>
              <th>
                <code>{row.algorithm}</code>
              </th>
              <td className={row.quantum}>{row.quantum}</td>
              {profile.dates.map((date, i) => [
                <td key={`${date}-s`} className={row.sign[i]?.decision} title={row.sign[i]?.reason ?? undefined}>
                  {decisionText(row.sign[i])}
                </td>,
                <td key={`${date}-v`} className={row.verify[i]?.decision} title={row.verify[i]?.reason ?? undefined}>
                  {decisionText(row.verify[i])}
                </td>,
              ])}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
    <p className="hint">
      {profile.dates.length === 1
        ? "No dated changes: this profile already rejects every quantum-vulnerable algorithm."
        : "Each column after today is the day a profile date takes effect (policy.check with { date })."}{" "}
      Restart with <code>LATTICEGATE_PROFILE=compat</code>, <code>pq-web</code> or <code>cnsa2-strict</code> to switch.
      Profiles are latticegate's reading of published guidance; adopting one does not make a product compliant with any
      of them.
    </p>
  </Step>
);

const BrowserStep = ({ data }: { data: Data }) => {
  const verify = useMutation({
    mutationFn: async (tamper: boolean) => {
      // Loaded only when asked for: the module and its ~0.9 MB of WebAssembly stay out of the page otherwise.
      const { jwt, info, LatticegateError } = await import("latticegate");
      const [jwks, issued] = await Promise.all([
        http("GET", "/.well-known/jwks.json"),
        http("GET", "/api/me/demo-token"),
      ]);
      const token = (issued.body as { token?: string } | null)?.token;
      if (token === undefined) return { ok: false as const, code: "not_signed_in", message: "Sign in first (step 2)." };
      const [h, p, s = ""] = token.split(".");
      const candidate = tamper ? `${h}.${p}.${s.startsWith("A") ? "B" : "A"}${s.slice(1)}` : token;
      const started = performance.now();
      try {
        // Issuer, audience and algorithms come from this page's configuration, never from the token.
        const verified = await jwt.verify(candidate, JSON.stringify(jwks.body), {
          algorithms: data.profile.verifierAccepts,
          issuer: data.browserDemo.issuer,
          audience: data.browserDemo.audience,
          typ: "at+jwt",
        });
        const about = await info();
        return {
          ok: true as const,
          milliseconds: Math.round((performance.now() - started) * 10) / 10,
          algorithm: verified.algorithm,
          keyId: verified.keyId,
          claims: verified.claims,
          backend: about.backend,
        };
      } catch (error) {
        if (error instanceof LatticegateError) return { ok: false as const, code: error.code, message: error.message };
        throw error;
      }
    },
  });
  return (
    <Step n={5} title="Optional: verify a token in this browser">
      <aside className="callout">
        <strong>Browsers rarely need this.</strong> The server must verify every token anyway, so a check in the page is
        only a convenience, and the browser should not hold your access token at all (step 2). Post-quantum protection
        for the browser's own traffic comes from hybrid TLS key exchange (X25519MLKEM768), which current browsers
        already offer: turn it on at your servers and CDN. Do PQC in the frontend when the browser itself signs or
        encrypts (document signing, end-to-end encryption).
      </aside>
      <p>
        The buttons load the WebAssembly build, fetch <code>/.well-known/jwks.json</code> and a 60-second token, and run{" "}
        <code>jwt.verify</code> here. The token has its own issuer (<code>{data.browserDemo.issuer}</code>), its own
        audience (<code>{data.browserDemo.audience}</code>) and no scope, so no service that trusts the real issuer
        accepts it; a token that reaches page JavaScript must be useless anywhere else.
      </p>
      <div className="actions">
        <button type="button" onClick={() => verify.mutate(false)} disabled={verify.isPending}>
          Verify in this browser
        </button>
        <button type="button" className="secondary" onClick={() => verify.mutate(true)} disabled={verify.isPending}>
          Verify a copy with one signature character changed
        </button>
      </div>
      {verify.data && <Json value={verify.data} />}
      {verify.error && <Json value={{ error: String(verify.error) }} />}
    </Step>
  );
};

const Json = ({ value }: { value: unknown }) => <pre>{JSON.stringify(value, null, 2)}</pre>;
