// The minimal React Router app of test/react-router.test.ts: React Router's Vite plugin, which
// needs a config file of its own.
import { reactRouter } from "@react-router/dev/vite";
import { defineConfig } from "vite";

export default defineConfig({ logLevel: "error", plugins: [reactRouter()] });
