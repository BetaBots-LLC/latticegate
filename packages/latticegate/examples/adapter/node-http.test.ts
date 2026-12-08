// The test of examples/adapter/node-http.ts with the adapter kit, as the recipe "Write an adapter"
// shows it. Run with `node --test`; scripts/check-recipes.mjs runs it.
// readme:start
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { type AdapterAnswer, type AdapterRequest, checkAdapter, createAdapterFixture } from "latticegate/testing";
import { requireAuth } from "./node-http.ts";

test("the node:http adapter passes the adapter kit", async () => {
  const fixture = await createAdapterFixture();
  const protect = requireAuth(fixture.authenticatorOptions());
  const orders = protect((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ user: req.auth.claims.sub }));
  });

  // The kit's planted cases: what code before the adapter puts in req.auth, and what is there afterwards.
  let planted: object | undefined;
  let after: Promise<unknown> = Promise.resolve();
  const server = createServer((req, res) => {
    after = new Promise((resolve) => res.on("finish", () => resolve((req as { auth?: unknown }).auth)));
    if (planted !== undefined) Object.assign(req, { auth: planted });
    return orders(req, res);
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;

  // One request over a real socket: a header named twice is sent as two fields, and the body, if any, as it is.
  const send = (r: AdapterRequest) =>
    new Promise<AdapterAnswer>((resolve, reject) => {
      planted = r.plant;
      const length = r.body === undefined ? [] : ["content-length", String(Buffer.byteLength(r.body))];
      const headers = ["host", `127.0.0.1:${port}`, ...length, ...r.headers.flat()];
      request({ host: "127.0.0.1", port, method: r.method, path: r.path, headers }, (res) => {
        let body = "";
        res.setEncoding("utf8").on("data", (chunk: string) => {
          body += chunk;
        });
        res.on("end", async () =>
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body, auth: await after }),
        );
      })
        .on("error", reject)
        .end(r.body);
    });

  try {
    const report = await checkAdapter({ fixture, send });
    assert.ok(report.ok, report.summary);
  } finally {
    server.close();
  }
});
// readme:end
