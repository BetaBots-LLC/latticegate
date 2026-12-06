// README, "latticegate/exchange": the token endpoint in each framework. Run by test/readme.test.ts.
// readme:start
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import { tokens } from "./exchange-clerk.js";

// Hono, and anything that hands you a Request (Cloudflare Workers, Bun, Deno):
export const hono = new Hono().post("/oauth/token", (c) => tokens.handler(c.req.raw));

// Express 5 or 4: mounted before any body parser, which would consume the form.
export const app = express();
app.post("/oauth/token", tokens.nodeHandler);

// Fastify 5: a scope that leaves the request body to the exchange.
export const fastify = Fastify();
fastify.register(async (scope) => {
  scope.removeAllContentTypeParsers();
  scope.addContentTypeParser("*", (_request, _payload, done) => done(null));
  scope.post("/oauth/token", async (request, reply) => {
    reply.hijack();
    await tokens.nodeHandler(request.raw, reply.raw);
  });
});

// TanStack Start: a server route, in src/routes/oauth/token.ts
// (https://tanstack.com/start/latest/docs/framework/react/guide/server-routes):
//
//   export const Route = createFileRoute("/oauth/token")({
//     server: { handlers: { POST: ({ request }) => tokens.handler(request) } },
//   });
// readme:end
