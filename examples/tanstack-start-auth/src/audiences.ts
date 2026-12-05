// Token audiences (`aud`), shared by the server and the page.

/** The orders service: the only `aud` it accepts. */
export const SERVICE_AUDIENCE = "orders-api";
/** The token handed to the browser in step 5. The orders service rejects it. */
export const BROWSER_AUDIENCE = "browser-demo";
