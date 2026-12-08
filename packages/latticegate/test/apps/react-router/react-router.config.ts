// The minimal React Router app of test/react-router.test.ts: framework mode, rendered on the server,
// built into the directory test/apps/build.mjs names (one per build, under build/).
import type { Config } from "@react-router/dev/config";

export default { ssr: true, buildDirectory: process.env.LATTICEGATE_TEST_BUILD ?? "build" } satisfies Config;
