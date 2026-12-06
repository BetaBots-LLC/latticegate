// README, "latticegate/session": rotating the secret. Run by test/readme.test.ts.
// readme:start
import { createMemorySessionStore, createSessionManager } from "latticegate/session";

// During a rotation: new cookies are signed with the first secret; cookies signed with
// the second still verify. Once maxAge (8 hours by default) has passed, remove the second.
export const sessions = createSessionManager<{ userId: string }>({
  secret: [process.env.SESSION_SECRET, process.env.SESSION_SECRET_PREVIOUS],
  store: createMemorySessionStore(), // development only
});
// readme:end
