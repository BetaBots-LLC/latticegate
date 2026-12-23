// Three actions. Astro runs "wipe" for a POST to /_actions/wipe, and for a form posted to any page
// with ?_action=wipe; "admin.drop" is in a group, and "admin.users.purge" in a group of that group,
// which Astro names with dots. Each records its runs for the test process, with the user the
// middleware verified.
import { defineAction } from "astro:actions";

type Ran = { actionRan?: unknown[] };
type Context = { locals: { auth?: { claims: { sub?: string } } } };

const recorded = (action: string) =>
  defineAction({
    accept: "form",
    handler: (_input: FormData, context: Context) => {
      const test = (globalThis as { latticegateTest?: Ran }).latticegateTest;
      test?.actionRan?.push({ action, user: context.locals.auth?.claims.sub ?? null });
      return { done: true };
    },
  });

export const server = {
  wipe: recorded("wipe"),
  admin: { drop: recorded("admin.drop"), users: { purge: recorded("admin.users.purge") } },
};
