// The minimal SvelteKit app of test/sveltekit.test.ts. The hooks under test come from the test
// process (globalThis.latticegateTest), which builds this app and runs its server in-process; they
// run in SvelteKit's own sequence(), with SvelteKit's own event and resolve().

import { sequence } from "@sveltejs/kit/hooks";

type Handle = (input: { event: unknown; resolve: (event: unknown) => Promise<Response> }) => Promise<Response>;
type Hooks = { before?: Handle; handle: Handle; after?: Handle };

const hooks = (): Hooks => {
  const test = (globalThis as { latticegateTest?: Hooks }).latticegateTest;
  if (test === undefined) throw new Error("set globalThis.latticegateTest.handle before a request");
  return test;
};
const passThrough: Handle = ({ event, resolve }) => resolve(event);

export const handle = sequence(
  (input) => (hooks().before ?? passThrough)(input as never),
  (input) => hooks().handle(input as never),
  (input) => (hooks().after ?? passThrough)(input as never),
);
