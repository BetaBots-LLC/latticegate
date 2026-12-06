// The README's "latticegate/testing" examples are test files themselves:
// importing them here registers their tests, which run against the README's
// own apps (examples/kit/hono.ts, tanstack-start.ts) with no identity
// provider. They run in this file, apart from test/readme.test.ts, whose
// fetch serves another issuer's keys at the same URL.

import "../examples/kit/testing-hono.js";
import "../examples/kit/testing-express.js";
import "../examples/kit/testing-tanstack-start.js";
