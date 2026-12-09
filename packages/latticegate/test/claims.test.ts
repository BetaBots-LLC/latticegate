// Typed, validated claims: the `claims` option (a Standard Schema) of
// jwt.verify, createAuthenticator and every adapter. Real zod and valibot
// schemas and hand-written Standard Schema objects; the type assertions
// below are checked by `pnpm typecheck` (test/tsconfig.json).

import type { AddressInfo } from "node:net";
import { Controller, Get, Module, Req, UseGuards } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { createMiddleware } from "@tanstack/react-start";
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import Koa from "koa";
import * as v from "valibot";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { createAuthenticator } from "../dist/auth.js";
import { requireAuth as expressAuth } from "../dist/express.js";
import { requireAuth as fastifyAuth } from "../dist/fastify.js";
import { requireAuth as honoAuth } from "../dist/hono.js";
import { requireAuth as koaAuth } from "../dist/koa.js";
import { requireAuth as nestAuth } from "../dist/nestjs.js";
import { type ClaimsSchema, jwk, jwt, type LatticegateError, type StandardSchemaV1 } from "../dist/node.js";
import { runRequestMiddleware, requireAuth as startAuth } from "../dist/tanstack-start.js";
import { createTestIssuer } from "../dist/testing.js";
import { rejects, throws } from "./kit-helpers.js";

const ISSUER = "https://id.example.com";
const AUDIENCE = "orders-api";
const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

const Claims = z.object({
  orgId: z.string(),
  roles: z.array(z.enum(["admin", "member"])),
});

const setup = async () => {
  const issuer = await createTestIssuer({ issuer: ISSUER, audience: AUDIENCE });
  // The test issuer's own key set: the only one whose verifiers accept its test tokens.
  const { keys } = issuer.authenticatorOptions();
  const verify = <S extends ClaimsSchema>(token: string, claims: S) =>
    jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE, claims });
  return { issuer, keys, verify };
};

/** A hand-written Standard Schema: what any library that implements the interface hands over. */
const handWritten = <T>(
  check: (value: Record<string, unknown>) => StandardSchemaV1.Result<T> | Promise<StandardSchemaV1.Result<T>>,
): StandardSchemaV1<unknown, T> => ({
  "~standard": {
    version: 1,
    vendor: "hand-written",
    validate: (value) => check(value as Record<string, unknown>),
  },
});

describe("jwt.verify with a claims schema", () => {
  it("zod: the claims have the schema's output type, the verified claims stay", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "user-123", orgId: "acme", roles: ["admin"], email: "a@example.com" });
    const { claims } = await verify(token, Claims);
    const orgId: string = claims.orgId;
    const roles: ("admin" | "member")[] = claims.roles;
    const exp: number = claims.exp;
    const iss: string = claims.iss;
    // @ts-expect-error a claim the schema does not declare is not in the type
    void claims.orgID;
    expect({ orgId, roles, iss, sub: claims.sub }).toEqual({
      orgId: "acme",
      roles: ["admin"],
      iss: ISSUER,
      sub: "user-123",
    });
    expect(exp).toBeGreaterThan(Date.now() / 1000);
    // zod strips undeclared claims; the protected ones come back from the token.
    expect(claims).not.toHaveProperty("email");
    expect(claims).toMatchObject({ aud: AUDIENCE, latticegate_test_token: true });
    expect(typeof claims.jti).toBe("string");
  });

  it("valibot: the same, and a refused token names the paths, never the values or the schema's messages", async () => {
    const { issuer, verify } = await setup();
    const Valibot = v.object({ orgId: v.pipe(v.string(), v.minLength(3)), plan: v.picklist(["free", "pro"]) });
    const ok = await verify(await issuer.tokenFor({ sub: "u", orgId: "acme", plan: "pro" }), Valibot);
    const plan: "free" | "pro" = ok.claims.plan;
    expect(plan).toBe("pro");
    const bad = await issuer.tokenFor({ sub: "u", orgId: "x1", plan: "enterprise-secret-plan" });
    const error = await rejects(verify(bad, Valibot), "ERR_JWT_CLAIMS_REJECTED");
    expect(error.kind).toBe("policy");
    expect(error.message).toContain("orgId, plan");
    expect(error.message).toContain("(valibot)");
    // valibot's messages quote the received value; none of it reaches the error.
    expect(error.message).not.toContain("enterprise-secret-plan");
    expect(error.message).not.toContain('"x1"');
    expect(error.message).not.toMatch(/Invalid|Expected|received/i);
  });

  it("a missing claim and nested paths", async () => {
    const { issuer, verify } = await setup();
    const error = await rejects(
      verify(await issuer.tokenFor({ sub: "u", roles: ["admin", "root"] }), Claims),
      "ERR_JWT_CLAIMS_REJECTED",
    );
    expect(error.message).toContain("at orgId, roles.1;");
    expect(error.message).not.toContain("root");
  });

  it("a hand-written schema, synchronous and asynchronous", async () => {
    const { issuer, verify } = await setup();
    const sync = handWritten((c) =>
      typeof c.tenant === "string" ? { value: { tenant: c.tenant } } : { issues: [{ message: "x", path: ["tenant"] }] },
    );
    const async = handWritten(async (c) => {
      await new Promise((resolve) => setTimeout(resolve, 1));
      return c.tenant === "acme"
        ? { value: { tenant: "acme" as const } }
        : { issues: [{ message: "x", path: [{ key: "tenant" }] }] };
    });
    const token = await issuer.tokenFor({ sub: "u", tenant: "acme" });
    const tenant: string = (await verify(token, sync)).claims.tenant;
    const literal: "acme" = (await verify(token, async)).claims.tenant;
    expect([tenant, literal]).toEqual(["acme", "acme"]);
    const other = await issuer.tokenFor({ sub: "u", tenant: "globex" });
    expect((await rejects(verify(other, async), "ERR_JWT_CLAIMS_REJECTED")).message).toContain("at tenant;");
    // A root issue (no path), symbols and hostile keys are described, not copied.
    const odd = handWritten(() => ({
      issues: [
        { message: "m" },
        { message: "m", path: [Symbol("s")] },
        { message: "m", path: [`a\nb${"k".repeat(100)}`] },
      ],
    }));
    const message = (await rejects(verify(token, odd), "ERR_JWT_CLAIMS_REJECTED")).message;
    expect(message).toContain("(the claims), [symbol], a\\u{a}b");
    expect(message).not.toContain("\n");
    expect(message).not.toContain("k".repeat(70));
  });

  it("zod with an asynchronous refinement is awaited", async () => {
    const { issuer, verify } = await setup();
    const known = new Set(["acme"]);
    const Async = z.object({
      orgId: z.string().refine(async (id) => {
        await new Promise((resolve) => setTimeout(resolve, 1));
        return known.has(id);
      }),
    });
    expect((await verify(await issuer.tokenFor({ sub: "u", orgId: "acme" }), Async)).claims.orgId).toBe("acme");
    await rejects(verify(await issuer.tokenFor({ sub: "u", orgId: "globex" }), Async), "ERR_JWT_CLAIMS_REJECTED");
  });

  it("runs only after every other check has passed", async () => {
    const { issuer, verify } = await setup();
    const validate = vi.fn((value: unknown) => ({ value }));
    const spy: ClaimsSchema = { "~standard": { version: 1, vendor: "spy", validate } };
    await rejects(verify(await issuer.tokenFor({ sub: "u" }, { expired: true }), spy), "ERR_JWT_EXPIRED");
    await rejects(
      verify(await issuer.tokenFor({ sub: "u" }, { wrongAudience: true }), spy),
      "ERR_JWT_AUDIENCE_MISMATCH",
    );
    await rejects(verify(await issuer.tokenFor({ sub: "u" }, { wrongIssuer: true }), spy), "ERR_JWT_UNKNOWN_ISSUER");
    await rejects(verify(await issuer.tokenFor({ sub: "u" }, { tampered: true }), spy), "ERR_JWT_SIGNATURE_INVALID");
    await rejects(
      verify(await issuer.tokenFor({ sub: "u" }, { classical: true }), spy),
      "ERR_JWT_ALGORITHM_NOT_ALLOWED",
    );
    expect(validate).not.toHaveBeenCalled();
    await verify(await issuer.tokenFor({ sub: "u" }), spy);
    expect(validate).toHaveBeenCalledTimes(1);
  });
});

describe("a schema cannot weaken a check", () => {
  it("an output that changes sub is refused (ERR_CONFIGURATION), whatever the schema library", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "Alice" });
    const lower = z.object({ sub: z.string().transform((s) => s.toLowerCase()) });
    const error = await rejects(verify(token, lower), "ERR_CONFIGURATION");
    expect(error.message).toMatch(/changes the sub claim.*another name/);
    // The same transform that leaves this token's sub as it is passes, and the token decides.
    expect((await verify(await issuer.tokenFor({ sub: "alice" }), lower)).claims.sub).toBe("alice");
    // Under another name, a transformed value is the schema's to give.
    const renamed = z.object({ sub: z.string() }).transform((c) => ({ ...c, userId: c.sub.toLowerCase() }));
    const { claims } = await verify(token, renamed);
    expect({ sub: claims.sub, userId: claims.userId }).toEqual({ sub: "Alice", userId: "alice" });
  });

  it("an output that changes exp (a later time, or a Date) is refused", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u" });
    const later = handWritten((c) => ({ value: { ...c, exp: Number(c.exp) + 86_400 } }));
    expect((await rejects(verify(token, later), "ERR_CONFIGURATION")).message).toContain("changes the exp claim");
    const asDate = z.object({ exp: z.number().transform((s) => new Date(s * 1000)) });
    await rejects(verify(token, asDate), "ERR_CONFIGURATION");
  });

  it("an output that adds a protected claim the token lacks (a default sub, a scope) is refused", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u", orgId: "acme" });
    // A token without sub (an issuer of latticegate always sets one; another may not).
    const key = await jwk.generate();
    const bare = await jwt.sign({ iss: ISSUER, aud: AUDIENCE, orgId: "acme" }, key, { type: "at+jwt" });
    const withDefault = z.object({ sub: z.string().default("anonymous") });
    const verifyBare = jwt.verify(bare, await jwk.toPublic(key), {
      algorithms: ["ML-DSA-65"],
      issuer: ISSUER,
      audience: AUDIENCE,
      claims: withDefault,
    });
    expect((await rejects(verifyBare, "ERR_CONFIGURATION")).message).toContain("adds the sub claim");
    const escalate = handWritten((c) => ({ value: { ...c, scope: "orders:write admin" } }));
    expect((await rejects(verify(token, escalate), "ERR_CONFIGURATION")).message).toContain("adds the scope claim");
  });

  it("an output that drops protected claims gets them back from the token; changing them through the input changes nothing", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u", scope: "orders:read", act: { sub: "admin-1" } });
    const empty = handWritten((c) => {
      c.sub = "mallory"; // the schema's input is a copy
      c.exp = 1;
      return { value: {} };
    });
    const { claims } = await verify(token, empty);
    expect(claims).toMatchObject({
      sub: "u",
      iss: ISSUER,
      aud: AUDIENCE,
      scope: "orders:read",
      act: { sub: "admin-1" },
    });
    expect(claims.exp).toBeGreaterThan(Date.now() / 1000);
    // Equal values in another member order are the same value.
    const reordered = handWritten((c) => ({ value: { act: { ...(c.act as object) }, sub: c.sub } }));
    expect((await verify(token, reordered)).claims.act).toEqual({ sub: "admin-1" });
  });

  it("an output that is not an object, and a schema that throws, are configuration errors", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u" });
    // A schema of something else refuses every token; one that turns the claims into a string is the server's bug.
    await rejects(verify(token, z.string()), "ERR_JWT_CLAIMS_REJECTED");
    const toText = z.object({}).transform(() => "text");
    expect((await rejects(verify(token, toText), "ERR_CONFIGURATION")).message).toMatch(
      /must describe the claims object/,
    );
    const arrays = handWritten(() => ({ value: [] }));
    await rejects(verify(token, arrays), "ERR_CONFIGURATION");
    const throwing = handWritten(() => {
      throw new Error("schema bug");
    });
    const error = await rejects(verify(token, throwing), "ERR_CONFIGURATION");
    expect(error.message).toContain("threw instead of returning issues");
    expect((error.cause as Error).message).toBe("schema bug");
    const nothing = handWritten(() => undefined as never);
    await rejects(verify(token, nothing), "ERR_CONFIGURATION");
  });
});

describe("the claims option is checked when the verifier is created", () => {
  it("refuses what is not a Standard Schema, with what to pass instead", () => {
    const options = { issuer: ISSUER, audience: AUDIENCE, jwksUri: `${ISSUER}/.well-known/jwks.json` };
    const refused = (claims: unknown, message: RegExp) => {
      let caught: unknown;
      try {
        createAuthenticator({ ...options, claims: claims as ClaimsSchema });
      } catch (error) {
        caught = error;
      }
      expect((caught as LatticegateError).code).toBe("ERR_CONFIGURATION");
      expect((caught as LatticegateError).message).toMatch(message);
    };
    refused({ orgId: "string" }, /no "~standard" property.*z\.object/);
    refused("z.object()", /must be a schema/);
    refused(null, /must be a schema/);
    refused({ "~standard": { version: 2, vendor: "x", validate: () => ({ value: {} }) } }, /version 2, not 1/);
    refused({ "~standard": { version: 1, vendor: "x" } }, /no validate function/);
    throws(() => createAuthenticator({ ...options, schema: Claims } as never), /did you mean claims/);
    throws(() => createAuthenticator({ ...options, requiredClaims: ["orgId"] } as never), /claims: z\.object/);
  });

  it("reads the schema once: replacing its validate later changes nothing", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const props = { version: 1 as const, vendor: "mutable", validate: (value: unknown) => ({ value }) };
    const schema: { "~standard": StandardSchemaV1.Props } = { "~standard": props };
    const auth = createAuthenticator({ ...issuer.authenticatorOptions(), claims: schema });
    schema["~standard"] = { ...props, validate: () => ({ issues: [{ message: "replaced" }] }) };
    await auth.authenticate(bearer(await issuer.tokenFor({ sub: "u" })));
  });
});

describe("createAuthenticator and the adapters with a claims schema", () => {
  it("a token whose claims the schema refuses is answered 401 invalid_token, before the scopes (403)", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const errors: LatticegateError[] = [];
    const auth = createAuthenticator({
      ...issuer.authenticatorOptions(),
      scopes: ["orders:read"],
      claims: Claims,
      onError: (error) => errors.push(error),
    });
    const ok = await auth.authenticate(
      bearer(await issuer.tokenFor({ sub: "u", orgId: "acme", roles: [], scope: "orders:read" })),
    );
    const orgId: string = ok.claims.orgId;
    expect(orgId).toBe("acme");
    for (const scope of ["orders:read", "other"]) {
      const failure = await auth
        .authenticate(bearer(await issuer.tokenFor({ sub: "u", orgId: 7, scope })))
        .catch((error: unknown) => auth.failure(error));
      expect(failure).toMatchObject({ status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
      expect(JSON.stringify(failure)).not.toContain("orgId");
    }
    expect(errors.map((e) => e.code)).toEqual(["ERR_JWT_CLAIMS_REJECTED", "ERR_JWT_CLAIMS_REJECTED"]);
    const scopeless = await auth
      .authenticate(bearer(await issuer.tokenFor({ sub: "u", orgId: "acme", roles: [] })))
      .catch((error: unknown) => auth.failure(error));
    expect(scopeless).toMatchObject({ status: 403 });
    // A schema that changes a protected claim is the server's problem: 500.
    const broken = createAuthenticator({
      ...issuer.authenticatorOptions(),
      claims: z.object({ sub: z.string().transform(() => "admin") }),
    });
    const answer = await broken
      .authenticate(bearer(await issuer.tokenFor({ sub: "u" })))
      .catch((error: unknown) => broken.failure(error));
    expect(answer).toMatchObject({ status: 500 });
  });

  it("Hono: c.get('auth').claims has the schema's type", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const app = new Hono()
      .use("/api/*", honoAuth({ ...issuer.authenticatorOptions(), claims: Claims }))
      .get("/api/org", (c) => {
        const orgId: string = c.get("auth").claims.orgId;
        // @ts-expect-error not in the schema
        void c.get("auth").claims.tenant;
        return c.json({ orgId });
      });
    const ok = await app.request("/api/org", {
      headers: bearer(await issuer.tokenFor({ sub: "u", orgId: "acme", roles: [] })),
    });
    expect(await ok.json()).toEqual({ orgId: "acme" });
    const refused = await app.request("/api/org", { headers: bearer(await issuer.tokenFor({ sub: "u", roles: [] })) });
    expect(refused.status).toBe(401);
  });

  it("Express: auth.from(req) is typed, and throws for a request the middleware did not let through", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = expressAuth({ ...issuer.authenticatorOptions(), claims: Claims });
    const app = express();
    app.get("/api/org", auth, (req, res) => {
      const orgId: string = auth.from(req).claims.orgId;
      res.json({ orgId, plain: req.auth?.claims.orgId });
    });
    const read = (req: express.Request, res: express.Response) => {
      try {
        res.json({ orgId: auth.from(req).claims.orgId });
      } catch (error) {
        res.status(500).json({ code: (error as LatticegateError).code });
      }
    };
    app.get("/unprotected", read);
    // An auth value planted by other code is not a verification by this middleware.
    app.get(
      "/planted",
      (req, _res, next) => {
        req.auth = { claims: { iss: ISSUER, orgId: "planted" } } as never;
        next();
      },
      read,
    );
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    try {
      const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const token = await issuer.tokenFor({ sub: "u", orgId: "acme", roles: ["member"] });
      expect(await (await fetch(`${base}/api/org`, { headers: bearer(token) })).json()).toEqual({
        orgId: "acme",
        plain: "acme",
      });
      expect(
        (await fetch(`${base}/api/org`, { headers: bearer(await issuer.tokenFor({ sub: "u", roles: [] })) })).status,
      ).toBe(401);
      for (const path of ["/unprotected", "/planted"]) {
        const unprotected = await fetch(`${base}${path}`, { headers: bearer(token) });
        expect(await unprotected.json(), path).toEqual({ code: "ERR_CONFIGURATION" });
      }
    } finally {
      server.close();
    }
  });

  it("Fastify: auth.from(request) is typed, and throws for a request the hook did not let through", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = fastifyAuth({ ...issuer.authenticatorOptions(), claims: Claims });
    const app = Fastify();
    app.get("/api/org", { preHandler: auth }, async (request) => {
      const roles: ("admin" | "member")[] = auth.from(request).claims.roles;
      return { roles };
    });
    app.get("/unprotected", async (request) => auth.from(request).claims.orgId);
    const plant = async (request: { auth?: unknown }) => {
      request.auth = { claims: { iss: ISSUER, orgId: "planted" } };
    };
    app.get("/planted", { preHandler: plant }, async (request) => auth.from(request).claims.orgId);
    const token = await issuer.tokenFor({ sub: "u", orgId: "acme", roles: ["admin"] });
    expect((await app.inject({ url: "/api/org", headers: bearer(token) })).json()).toEqual({ roles: ["admin"] });
    expect((await app.inject({ url: "/unprotected", headers: bearer(token) })).statusCode).toBe(500);
    expect((await app.inject({ url: "/planted", headers: bearer(token) })).statusCode).toBe(500);
    await app.close();
  });

  it("Koa: ctx.state.auth and auth.from(ctx) are typed; from() throws for a request the middleware did not let through", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = koaAuth({ ...issuer.authenticatorOptions(), claims: Claims });
    // Chained: the state type reaches the middleware after it.
    const app = new Koa().use(auth).use((ctx) => {
      const orgId: string = ctx.state.auth.claims.orgId;
      // @ts-expect-error not in the schema
      void ctx.state.auth.claims.tenant;
      const roles: ("admin" | "member")[] = auth.from(ctx).claims.roles;
      ctx.body = { orgId, roles };
    });
    // Not behind the middleware, and with a value planted by other code: not a verification by it.
    const other = new Koa().use((ctx) => {
      if (ctx.path === "/planted") ctx.state.auth = { claims: { iss: ISSUER, orgId: "planted" } };
      try {
        ctx.body = { orgId: auth.from(ctx).claims.orgId };
      } catch (error) {
        ctx.status = 500;
        ctx.body = { code: (error as LatticegateError).code };
      }
    });
    const servers = [app.listen(0, "127.0.0.1"), other.listen(0, "127.0.0.1")];
    await Promise.all(servers.map((s) => new Promise<void>((resolve) => s.once("listening", resolve))));
    try {
      const [base, otherBase] = servers.map((s) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`);
      const token = await issuer.tokenFor({ sub: "u", orgId: "acme", roles: ["member"] });
      expect(await (await fetch(`${base}/api/org`, { headers: bearer(token) })).json()).toEqual({
        orgId: "acme",
        roles: ["member"],
      });
      expect(
        (await fetch(`${base}/api/org`, { headers: bearer(await issuer.tokenFor({ sub: "u", roles: [] })) })).status,
      ).toBe(401);
      for (const path of ["/unprotected", "/planted"]) {
        const unprotected = await fetch(`${otherBase}${path}`, { headers: bearer(token) });
        expect(await unprotected.json(), path).toEqual({ code: "ERR_CONFIGURATION" });
      }
    } finally {
      for (const s of servers) s.close();
    }
  });

  it("NestJS: auth.from(req) is typed, and throws for a request the guard did not let through", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = nestAuth({ ...issuer.authenticatorOptions(), claims: Claims });
    const read = (req: object) => {
      try {
        return { orgId: auth.from(req).claims.orgId };
      } catch (error) {
        return { code: (error as LatticegateError).code };
      }
    };
    @Controller()
    class OrgController {
      @Get("api/org")
      @UseGuards(auth)
      org(@Req() req: { auth?: { claims: { orgId?: unknown } } }) {
        const roles: ("admin" | "member")[] = auth.from(req).claims.roles;
        // @ts-expect-error not in the schema
        void auth.from(req).claims.tenant;
        return { orgId: auth.from(req).claims.orgId, plain: req.auth?.claims.orgId, roles };
      }

      @Get("unprotected")
      unprotected(@Req() req: object) {
        return read(req);
      }

      @Get("planted")
      planted(@Req() req: { auth?: unknown }) {
        req.auth = { claims: { iss: ISSUER, orgId: "planted" } };
        return read(req);
      }
    }
    @Module({ controllers: [OrgController] })
    class AppModule {}
    const app = await NestFactory.create(AppModule, { logger: false });
    await app.listen(0, "127.0.0.1");
    try {
      const base = `http://127.0.0.1:${(app.getHttpServer().address() as AddressInfo).port}`;
      const token = await issuer.tokenFor({ sub: "u", orgId: "acme", roles: ["admin"] });
      expect(await (await fetch(`${base}/api/org`, { headers: bearer(token) })).json()).toEqual({
        orgId: "acme",
        plain: "acme",
        roles: ["admin"],
      });
      expect(
        (await fetch(`${base}/api/org`, { headers: bearer(await issuer.tokenFor({ sub: "u", roles: [] })) })).status,
      ).toBe(401);
      for (const path of ["/unprotected", "/planted"]) {
        const unprotected = await fetch(`${base}${path}`, { headers: bearer(token) });
        expect(await unprotected.json(), path).toEqual({ code: "ERR_CONFIGURATION" });
      }
    } finally {
      await app.close();
    }
  });

  it("TanStack Start: context.auth.claims has the schema's type, in runRequestMiddleware too", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = createMiddleware().server(startAuth({ ...issuer.authenticatorOptions(), claims: Claims }));
    const answer = (token: string) =>
      runRequestMiddleware(
        auth,
        new Request("https://app.example/api/org", { headers: bearer(token) }),
        ({ context }) => {
          const orgId: string = context.auth.claims.orgId;
          return Response.json({ orgId });
        },
      );
    expect(await (await answer(await issuer.tokenFor({ sub: "u", orgId: "acme", roles: [] }))).json()).toEqual({
      orgId: "acme",
    });
    expect((await answer(await issuer.tokenFor({ sub: "u", orgId: 1 }))).status).toBe(401);
  });
});

describe("review fixes A4, A5, A8, A9, A10 and the surviving mutants", () => {
  it("a schema whose result throws from a getter (issues, value, an issue's path) is a configuration error, not a crash", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u" });
    const getter = (fields: PropertyDescriptorMap) =>
      handWritten(() => Object.defineProperties({}, fields) as StandardSchemaV1.Result<unknown>);
    const boom = () => {
      throw new TypeError("boom from the schema");
    };
    for (const schema of [
      getter({ issues: { get: boom, enumerable: true } }),
      getter({ value: { get: boom, enumerable: true } }),
      handWritten(() => ({ issues: [Object.defineProperty({ message: "m" }, "path", { get: boom })] })),
    ]) {
      const error = await rejects(verify(token, schema), "ERR_CONFIGURATION");
      expect(error.message).toContain("threw instead of returning issues");
    }
  });

  it("issue paths keep visible ASCII and escape everything else: bidi overrides, C1 controls, line separators", async () => {
    const { issuer, verify } = await setup();
    const keys = ["admin‮resu", "x\u009b31my", "line break", "back\\slash", "tab\there"];
    const token = await issuer.tokenFor({ sub: "u" });
    const schema = handWritten(() => ({ issues: keys.map((key) => ({ message: "m", path: ["perms", key] })) }));
    const message = (await rejects(verify(token, schema), "ERR_JWT_CLAIMS_REJECTED")).message;
    for (const char of ["‮", "\u009b", " ", "\t"]) expect(message).not.toContain(char);
    expect(message).toContain("admin\\u{202e}resu");
    expect(message).toContain("line\\u{2028}break");
    expect(message).toContain("back\\u{5c}slash");
    for (const char of message) expect(char === "…" || (char >= " " && char <= "~"), JSON.stringify(char)).toBe(true);
  });

  it("at most five paths are named, and the vendor name is cut at 32 characters", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u" });
    const seven = handWritten(() => ({
      issues: ["a", "b", "c", "d", "e", "f", "g"].map((k) => ({ message: "m", path: [k] })),
    }));
    const message = (await rejects(verify(token, seven), "ERR_JWT_CLAIMS_REJECTED")).message;
    expect(message).toContain("at a, b, c, d, e and 2 more;");
    expect(message).not.toContain(" f,");
    const vendor = `v${"x".repeat(100)}`;
    const long: ClaimsSchema = { "~standard": { version: 1, vendor, validate: () => ({ issues: [] }) } };
    const named = (await rejects(verify(token, long), "ERR_JWT_CLAIMS_REJECTED")).message;
    expect(named).not.toContain("x".repeat(40));
    expect(named).toContain(`(${vendor.slice(0, 32)}…)`);
  });

  it("issues that are not an array still refuse the token", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u" });
    for (const issues of [{}, "wrong", 1]) {
      const odd = handWritten(() => ({ issues }) as never);
      expect((await rejects(verify(token, odd), "ERR_JWT_CLAIMS_REJECTED")).message).toContain("at (the claims);");
    }
  });

  it("authentication and authorisation facts may be required and narrowed, never supplied or changed (A8)", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({
      sub: "u",
      roles: ["member"],
      acr: "1",
      azp: "web",
      client_id: "app",
      cnf: { jkt: "k" },
    });
    // Requiring and narrowing: accepted, the token's values handed out.
    const narrow = z.object({ roles: z.array(z.enum(["member", "admin"])), acr: z.enum(["1", "2"]) });
    expect((await verify(token, narrow)).claims.roles).toEqual(["member"]);
    for (const [name, schema] of [
      ["groups", z.object({ groups: z.array(z.string()).default(["admins"]) })],
      ["entitlements", handWritten((c) => ({ value: { ...c, entitlements: ["all"] } }))],
      ["amr", handWritten((c) => ({ value: { ...c, amr: ["mfa"] } }))],
      ["auth_time", handWritten((c) => ({ value: { ...c, auth_time: 1 } }))],
      ["sid", handWritten((c) => ({ value: { ...c, sid: "s" } }))],
      ["roles", z.object({ roles: z.array(z.string()).transform(() => ["admin"]) })],
      ["acr", z.object({ acr: z.coerce.number() })],
      ["azp", handWritten((c) => ({ value: { ...c, azp: "other" } }))],
      ["client_id", handWritten((c) => ({ value: { ...c, client_id: "other" } }))],
      ["cnf", handWritten((c) => ({ value: { ...c, cnf: { jkt: "other" } } }))],
    ] as const) {
      const error = await rejects(verify(token, schema as ClaimsSchema), "ERR_CONFIGURATION");
      expect(error.message, name).toContain(`the ${name} claim`);
    }
  });

  it("protected values compare as JSON: a shorter array, an object for an array, a member dropped are changes", async () => {
    const issuer = await createTestIssuer({ issuer: ISSUER, audience: [AUDIENCE, "billing"] });
    const { keys } = issuer.authenticatorOptions();
    const token = await issuer.tokenFor({ sub: "u", act: { sub: "admin", iss: "https://id" } });
    const verifyWith = (schema: ClaimsSchema) =>
      jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE, claims: schema });
    for (const [what, change] of [
      ["a shorter aud", (c: Record<string, unknown>) => ({ ...c, aud: [AUDIENCE] })],
      ["aud as an object", (c: Record<string, unknown>) => ({ ...c, aud: { 0: AUDIENCE, 1: "billing" } })],
      ["act without a member", (c: Record<string, unknown>) => ({ ...c, act: { sub: "admin" } })],
    ] as const) {
      await rejects(verifyWith(handWritten((c) => ({ value: change(c) }))), "ERR_CONFIGURATION").catch((error) => {
        throw new Error(`${what}: ${String(error)}`);
      });
    }
    const same = await verifyWith(handWritten((c) => ({ value: c })));
    expect((same.claims as Record<string, unknown>).act).toEqual({ sub: "admin", iss: "https://id" });
  });

  it("an asynchronous schema has 5 seconds, then the request gets a configuration error (A9)", async () => {
    const { issuer, verify } = await setup();
    const token = await issuer.tokenFor({ sub: "u" });
    vi.useFakeTimers();
    try {
      // The 5 seconds start when the schema is called: wait for that (the signature check before it may
      // run in the runtime's own ML-DSA, which completes outside the timers faked here).
      let called: () => void = () => undefined;
      const schemaCalled = new Promise<void>((resolve) => {
        called = resolve;
      });
      const never = handWritten(() => {
        called();
        return new Promise<never>(() => undefined);
      });
      const pending = verify(token, never).then(
        () => undefined,
        (error: unknown) => error as LatticegateError,
      );
      await schemaCalled;
      await vi.advanceTimersByTimeAsync(4999);
      let settled = false;
      void pending.then(() => {
        settled = true;
      });
      await Promise.resolve();
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(2);
      const error = await pending;
      expect(error?.code).toBe("ERR_CONFIGURATION");
      expect(error?.message).toContain("did not answer within 5 seconds");
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("validate is read once, at creation: replacing it later changes nothing (A10)", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const props = { version: 1 as const, vendor: "mutable", validate: (value: unknown) => ({ value }) };
    const auth = createAuthenticator({ ...issuer.authenticatorOptions(), claims: { "~standard": props } });
    props.validate = () => ({ issues: [{ message: "late" }] }) as never;
    expect((await auth.authenticate(bearer(await issuer.tokenFor({ sub: "u" })))).claims.sub).toBe("u");
  });

  it("Fastify: requireAuth(options).plugin protects a scope, and from() is typed there (A12)", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = fastifyAuth({ ...issuer.authenticatorOptions(), claims: Claims });
    const app = Fastify();
    await app.register(auth.plugin);
    app.get("/api/org", async (request) => {
      const orgId: string = auth.from(request).claims.orgId;
      return { orgId };
    });
    const token = await issuer.tokenFor({ sub: "u", orgId: "acme", roles: [] });
    expect((await app.inject({ url: "/api/org", headers: bearer(token) })).json()).toEqual({ orgId: "acme" });
    expect((await app.inject({ url: "/api/org" })).statusCode).toBe(401);
    await app.close();
  });
});
