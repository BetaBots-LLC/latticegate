// The minimal Astro app of test/astro.test.ts. The middleware under test comes from the test
// process (globalThis.latticegateTest), which runs Astro's dev server in-process; it runs in
// Astro's own sequence(), with Astro's own context and next().

import { sequence } from "astro:middleware";

type Next = () => Promise<Response>;
type Middleware = (context: unknown, next: Next) => Promise<Response>;
type Hooks = { beforeRequest?: Middleware; onRequest: Middleware; afterRequest?: Middleware };

const hooks = (): Hooks => {
  const test = (globalThis as { latticegateTest?: Hooks }).latticegateTest;
  if (test === undefined) throw new Error("set globalThis.latticegateTest.onRequest before a request");
  return test;
};
const passThrough: Middleware = (_context, next) => next();

export const onRequest = sequence(
  (context, next) => (hooks().beforeRequest ?? passThrough)(context, next),
  (context, next) => hooks().onRequest(context, next),
  (context, next) => (hooks().afterRequest ?? passThrough)(context, next),
);
