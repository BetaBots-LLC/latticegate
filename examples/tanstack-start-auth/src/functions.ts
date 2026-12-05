// Server functions the page calls. Their bodies run on the server only:
// TanStack Start replaces each one with a fetch in the browser bundle, so the
// `.server.ts` modules imported here never reach the browser.

import { createServerFn } from "@tanstack/react-start";
import { getRequest, setResponseHeader } from "@tanstack/react-start/server";
import { getApp, type ProbeVariant } from "~/server/app.server";

/** Everything the page shows on load: issuer, profile, current session. */
export const getOverview = createServerFn({ method: "GET" }).handler(async () => {
  // A GET that answers with this user's session: no cache may keep it.
  setResponseHeader("Cache-Control", "private, no-store");
  return (await getApp()).overview(getRequest());
});

const VARIANTS: readonly ProbeVariant[] = ["tampered", "wrong-audience", "no-token"];

/** Step 3: make the orders service reject a bad token, and show how. Needs a session. */
export const probeService = createServerFn({ method: "POST" })
  .validator((variant: ProbeVariant): ProbeVariant => {
    if (!VARIANTS.includes(variant)) throw new Error(`variant must be one of ${VARIANTS.join(", ")}`);
    return variant;
  })
  .handler(async ({ data }) => {
    setResponseHeader("Cache-Control", "private, no-store");
    return (await getApp()).probe(getRequest(), data);
  });
