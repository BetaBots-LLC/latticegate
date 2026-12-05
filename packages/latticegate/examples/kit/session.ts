// README, "latticegate/session". Run by test/readme.test.ts.
// readme:start
import { createMemorySessionStore, createSessionManager } from "latticegate/session";

const sessions = createSessionManager<{ userId: string; accessToken: string }>({
  secret: process.env.SESSION_SECRET, // 32+ random bytes, base64url
  store: createMemorySessionStore(), // development only: Redis or a database in production
});

// After login: the token stays on the server; the browser gets an opaque reference.
export async function signIn(userId: string, accessToken: string): Promise<Response> {
  const { setCookie } = await sessions.create({ userId, accessToken });
  return new Response(null, { status: 204, headers: { "set-cookie": setCookie } });
}

// On each request: the session, or null for a missing, forged or expired cookie.
export async function currentUser(request: Request): Promise<string | null> {
  const session = await sessions.read(request);
  return session?.data.userId ?? null;
}

// After a privilege change (re-authentication, a new role): a new session ID.
export async function elevate(request: Request): Promise<Response> {
  const session = await sessions.read(request);
  if (session === null) return new Response(null, { status: 401 });
  const { setCookie } = await sessions.rotate(session);
  return new Response(null, { status: 204, headers: { "set-cookie": setCookie } });
}

// Sign-out: the session ends and the cookie is cleared.
export async function signOut(request: Request): Promise<Response> {
  return new Response(null, { status: 204, headers: { "set-cookie": await sessions.destroy(request) } });
}
// readme:end
