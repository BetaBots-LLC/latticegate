// A remote form function. SvelteKit runs it for a call at its own address (/_app/remote/<id>) and
// for a form posted to any page with ?/remote=<id>. It records each run for the test process, with
// the user the hook verified.
import { form, getRequestEvent } from "$app/server";

type Ran = { remoteRan?: unknown[] };

export const save = form("unchecked", async (data) => {
  const locals = getRequestEvent().locals as { auth?: { claims: { sub?: string } } };
  const test = (globalThis as { latticegateTest?: Ran }).latticegateTest;
  test?.remoteRan?.push({ data, user: locals.auth?.claims.sub ?? null });
  return { saved: true };
});
