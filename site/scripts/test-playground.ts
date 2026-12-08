// The playground (/playground) in headless Chrome, as the built site serves
// it (scripts/lib/static-server.ts applies vercel.json's headers, the
// Content-Security-Policy among them). Run after `pnpm build` (`pnpm test`
// does both).
//
// Once the page says the package is ready, every request fails: the page
// must then read, verify and size tokens, refuse private keys and make
// throwaway ones without the network, and send nothing anywhere except the
// one JWK Set request the reader asks for. The tokens and keys come from the
// same npm package, run here in Node.js. The main path is also run with the
// keyboard alone, and the page is loaded once without JavaScript.
//
//   CHROME_PATH   the Chrome or Chromium executable (default: the usual place on macOS and Linux)

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as latticegate from "latticegate";
import { chromium, type Page } from "playwright-core";
import { serveSite } from "./lib/static-server.ts";

const SITE = fileURLToPath(new URL("../", import.meta.url));
const PUBLIC = `${SITE}.output/public`;
const started = Date.now();

const chrome = [
  process.env.CHROME_PATH,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].find((path): path is string => typeof path === "string" && path !== "" && existsSync(path));
if (!chrome) {
  console.error("No Chrome found. Install Google Chrome, or set CHROME_PATH to a Chrome or Chromium executable.");
  process.exit(1);
}
if (!existsSync(`${PUBLIC}/playground.html`)) {
  console.error("No .output/public/playground.html: run `pnpm build` first.");
  process.exit(1);
}

const failures: string[] = [];
const check = (ok: unknown, message: string) => {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${message}`);
  if (!ok) failures.push(message);
};

// ------------------------------------------------- tokens and keys ---

const ISSUER = "https://id.example.com";
const AUDIENCE = "orders-api";
const privateJwk = await latticegate.jwk.generate("ML-DSA-65");
const publicJwk = JSON.stringify(await latticegate.jwk.toPublic(privateJwk));
const claims = { iss: ISSUER, sub: "user-123", aud: AUDIENCE };
const valid = await latticegate.jwt.sign(claims, privateJwk);
const expired = await latticegate.jwt.sign(claims, privateJwk, { currentDate: new Date(Date.now() - 3_600_000) });
const [head = "", body = "", signature = ""] = valid.split(".");
const middle = Math.floor(signature.length / 2);
const tampered = `${head}.${body}.${signature.slice(0, middle)}${signature[middle] === "A" ? "B" : "A"}${signature.slice(middle + 1)}`;

// A classical ES256 token, expired, signed with WebCrypto.
const base64url = (bytes: Uint8Array | string) =>
  Buffer.from(typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes).toString("base64url");
const ecKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
const ecInput = `${base64url(JSON.stringify({ alg: "ES256", typ: "JWT" }))}.${base64url(
  JSON.stringify({ ...claims, iat: Math.floor(Date.now() / 1000) - 7200, exp: Math.floor(Date.now() / 1000) - 3600 }),
)}`;
const ecSignature = await crypto.subtle.sign(
  { name: "ECDSA", hash: "SHA-256" },
  ecKey.privateKey,
  new TextEncoder().encode(ecInput),
);
const classical = `${ecInput}.${base64url(new Uint8Array(ecSignature))}`;

const pem =
  "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBk3lFHnXTj0Q0Zw0b4Nd8mLM6q6M7l4F7lP0d9f2Q1x\n-----END PRIVATE KEY-----";

// ------------------------------------------------------------ page ---

const server = await serveSite(PUBLIC, JSON.parse(readFileSync(`${SITE}vercel.json`, "utf8")));
const browser = await chromium.launch({ executablePath: chrome, headless: true });

const tokenField = (page: Page) => page.getByLabel("Token", { exact: true });
const keyField = (page: Page) => page.getByLabel("Public JWK or JWK Set");
const verdict = (page: Page) => page.locator("#verify [aria-live]").last();
const summary = (page: Page) => page.locator(".playground-summary");

const open = async () => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  // Content-Security-Policy violations, from the first script on.
  await page.addInitScript(() => {
    const seen: string[] = [];
    (window as unknown as { __csp: string[] }).__csp = seen;
    document.addEventListener("securitypolicyviolation", (event) =>
      seen.push(`${event.violatedDirective} ${event.blockedURI}`),
    );
  });
  const consoleErrors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  page.on("pageerror", (error) => consoleErrors.push(error.message));
  await page.goto(`${server.origin}/playground`);
  await page.getByText(/^Ready: latticegate/).waitFor({ timeout: 20_000 });
  // From here on, the network is gone: every request fails, and is recorded,
  // except the site's icon, which the browser itself asks for when it likes.
  const requests: string[] = [];
  await context.route("**/*", (route) => {
    const url = route.request().url();
    if (!/^http:\/\/127\.0\.0\.1:\d+\/favicon\.(svg|ico)$/.test(url)) requests.push(url);
    return route.abort("internetdisconnected");
  });
  return { context, page, requests, consoleErrors };
};

const verify = async (page: Page, token: string, key = publicJwk) => {
  await tokenField(page).fill(token);
  await keyField(page).fill(key);
  await page.getByRole("button", { name: "Verify", exact: true }).click();
  await verdict(page)
    .getByText(/^(Verified|Not verified)$/)
    .waitFor({ timeout: 10_000 });
};

console.log("Playground, with the network blocked after the page loaded:");
{
  const { context, page, requests, consoleErrors } = await open();

  await tokenField(page).fill(valid);
  await summary(page).getByText("Not verified").waitFor();
  check(
    (await summary(page).textContent())?.includes(`ML-DSA-65Post-quantum${valid.length.toLocaleString("en-GB")} bytes`),
    "a token made by the package is decoded: ML-DSA-65, post-quantum, its size, not verified",
  );
  check(
    (await page.locator(".playground-facts").textContent())?.match(/Valid for \d+ minutes? more/),
    "its expiry is in words relative to now",
  );
  await page.locator(".playground-limits").waitFor();
  const cookieRow = page.locator(".playground-limits tr", { hasText: "RFC 6265" });
  check(
    (await cookieRow.textContent())?.includes(`${(valid.length + 48).toLocaleString("en-GB")}Too large by`),
    "the size checks come from policy.tokenBudget: an ML-DSA-65 token does not fit a 4,096-byte cookie",
  );
  check(
    (await page.locator(".playground-limits tr", { hasText: "nginx" }).textContent())?.includes("Fits"),
    "and it fits nginx's default header buffer",
  );
  check(
    (await page.getByLabel("Issuer").inputValue()) === ISSUER &&
      (await page.getByLabel("Audience").inputValue()) === AUDIENCE,
    "issuer and audience are filled in from the token",
  );

  await verify(page, valid);
  check((await verdict(page).textContent())?.includes("Verified"), "verified against its public JWK with jwt.verify");
  check(
    (await summary(page).textContent())?.includes("Verified in step 2") &&
      (await page.locator(".playground-json figcaption").first().textContent())?.includes("verified"),
    "the decoded view is labelled verified once verification succeeds",
  );

  await verify(page, expired);
  check(
    (await verdict(page).textContent())?.includes("ERR_JWT_EXPIRED") &&
      (await verdict(page).locator('a[href="/docs/reference/errors#err_jwt_expired"]').count()) === 1,
    "an expired token: ERR_JWT_EXPIRED, its message and a link to the code's page",
  );
  check(
    (await page.locator(".playground-facts").textContent())?.match(/Expired \d+ minutes? ago/),
    "and its expiry says how long ago",
  );

  await verify(page, tampered);
  check(
    (await verdict(page).textContent())?.includes("ERR_JWT_SIGNATURE_INVALID"),
    "a tampered token: ERR_JWT_SIGNATURE_INVALID",
  );

  await verify(page, classical);
  check(
    (await summary(page).textContent())?.includes("Classical: quantum-vulnerable"),
    "a classical ES256 token is labelled quantum-vulnerable",
  );
  check(
    (await verdict(page).textContent())?.startsWith("Not verified") &&
      (await verdict(page).textContent())?.includes("ERR_JWT_"),
    "and it is not verified",
  );

  for (const [what, text] of [
    ["a private JWK", JSON.stringify(privateJwk)],
    ["a PEM private key", pem],
  ] as const) {
    await keyField(page).fill(text);
    check(
      (await page.locator("#verify").textContent())?.includes("Refused: this is a private key") &&
        (await keyField(page).inputValue()) === "",
      `${what} in the key field is refused, and the field emptied`,
    );
  }
  await tokenField(page).fill(JSON.stringify(privateJwk));
  check(
    (await page.locator("#read").textContent())?.includes("Refused: this is a private key") &&
      (await tokenField(page).inputValue()) === "",
    "a private JWK in the token field is refused too",
  );

  await page.locator("#make label", { hasText: "ML-DSA-87" }).click();
  await page.getByRole("button", { name: "Make a key and a token" }).click();
  await page.getByText("Made an ML-DSA-87 key").waitFor({ timeout: 10_000 });
  check(
    (await page.locator(".playground-sizes").textContent())?.includes("2,592 bytes"),
    "make me one: an ML-DSA-87 key, with its sizes",
  );
  check(
    (await tokenField(page).inputValue()).split(".").length === 3 &&
      (await keyField(page).inputValue()).includes('"pub"'),
    "its token and public key are put in steps 1 and 2",
  );
  check(
    !(await page.locator("#make").textContent())?.includes('"priv"'),
    "its private key is not shown until asked for",
  );
  await page.getByRole("button", { name: "Show the private key" }).click();
  check(
    (await page.locator(".playground-throwaway").textContent())?.includes(
      "Throwaway: made in this page, never use it for anything real",
    ),
    "on request it is shown, labelled throwaway",
  );
  await page.getByRole("button", { name: "Verify", exact: true }).click();
  await verdict(page)
    .getByText(/^(Verified|Not verified)$/)
    .waitFor();
  check((await verdict(page).textContent())?.startsWith("Verified"), "the throwaway token verifies");

  check(requests.length === 0, `nothing was requested after the page loaded (${requests.join(", ") || "none"})`);

  await page.getByText("Fetch a JWK Set").click();
  const address = "https://jwks.example.test/.well-known/jwks.json";
  await page.getByLabel("JWK Set address").fill(address);
  await page.getByRole("button", { name: "Fetch", exact: true }).click();
  await page.getByText(/Your browser could not read that address/).waitFor({ timeout: 10_000 });
  check(
    requests.length === 1 && requests[0] === address,
    `Fetch sends one request, to the address typed and no other (${requests.join(", ")})`,
  );

  const traces = await page.evaluate(() => ({
    url: location.href,
    stored: [...Object.entries(localStorage), ...Object.entries(sessionStorage)].map(
      ([key, value]) => `${key}=${value}`,
    ),
    csp: (window as unknown as { __csp: string[] }).__csp,
  }));
  check(traces.url === `${server.origin}/playground`, "nothing was put in the address");
  check(
    traces.stored.every((entry) => !entry.includes("eyJ") && !entry.includes("pub")),
    "nothing pasted was stored",
  );
  check(traces.csp.length === 0, `no Content-Security-Policy violation (${traces.csp.join("; ") || "none"})`);
  check(
    consoleErrors.every((error) => !error.includes("eyJ") && !/Content Security Policy/i.test(error)),
    "no token or policy error in the console",
  );
  await context.close();
}

console.log("The main path with the keyboard alone:");
{
  const { context, page, requests } = await open();
  const focused = () =>
    page.evaluate(() => {
      const element = document.activeElement as HTMLInputElement | null;
      const style = element ? getComputedStyle(element) : undefined;
      return {
        label: (
          element?.getAttribute("aria-label") ??
          element?.labels?.[0]?.textContent ??
          element?.textContent ??
          ""
        ).trim(),
        type: element?.getAttribute("type") ?? "",
        tag: element?.tagName ?? "",
        visible: !!style && (style.outlineStyle !== "none" || style.boxShadow !== "none"),
      };
    });
  /** Presses Tab until the focused element matches; false if it never does. */
  const tabTo = async (matches: (element: Awaited<ReturnType<typeof focused>>) => boolean) => {
    for (let index = 0; index < 60; index++) {
      await page.keyboard.press("Tab");
      const element = await focused();
      if (matches(element)) return element;
    }
    return undefined;
  };
  await page.keyboard.press("Tab");
  check((await focused()).label === "Skip to content", "the first Tab reaches the skip link");
  await page.keyboard.press("Enter");
  const token = await tabTo((element) => element.tag === "TEXTAREA");
  check(token?.visible, "Tab reaches the token field, with a visible focus indicator");
  await page.keyboard.insertText(valid);
  const key = await tabTo((element) => element.tag === "TEXTAREA");
  check(key, "Tab reaches the public key field");
  await page.keyboard.insertText(publicJwk);
  const button = await tabTo((element) => element.tag === "BUTTON" && element.label === "Verify");
  check(button?.visible, "Tab reaches Verify, with a visible focus indicator");
  await page.keyboard.press("Enter");
  await verdict(page)
    .getByText(/^(Verified|Not verified)$/)
    .waitFor({ timeout: 10_000 });
  check(
    (await verdict(page).textContent())?.startsWith("Verified"),
    "Enter verifies, and the result is announced (aria-live)",
  );
  const radio = await tabTo((element) => element.type === "radio" && element.label === "ML-DSA-65");
  check(radio, "Tab reaches the parameter sets of step 3");
  await page.keyboard.press("ArrowLeft");
  await tabTo((element) => element.label === "Make a key and a token");
  await page.keyboard.press("Space");
  await page.getByText("Made an ML-DSA-44 key").waitFor({ timeout: 10_000 });
  check(true, "the arrow keys choose ML-DSA-44, Space makes a key and a token");
  await tabTo((element) => element.label === "Read it in step 1");
  await page.keyboard.press("Enter");
  check((await focused()).tag === "TEXTAREA", "Read it in step 1 moves the focus to the token");
  check(requests.length === 0, `nothing was requested (${requests.join(", ") || "none"})`);
  await context.close();
}

console.log("Without JavaScript:");
{
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(`${server.origin}/playground`);
  check(await page.locator(".playground-no-js").isVisible(), "the page says the tools need JavaScript");
  check(!(await tokenField(page).isVisible()), "and hides them");
  check(await page.getByRole("heading", { name: "How it works" }).isVisible(), "the explanation is there to read");
  await context.close();
}

await browser.close();
await server.close();
const seconds = ((Date.now() - started) / 1000).toFixed(1);
if (failures.length > 0) {
  console.error(`\n${failures.length} playground check(s) failed (${seconds} s).`);
  process.exit(1);
}
console.log(`\nAll playground checks passed in Chrome (${seconds} s).`);
