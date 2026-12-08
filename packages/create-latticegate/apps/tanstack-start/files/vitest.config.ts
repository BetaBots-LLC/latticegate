// Written by create-latticegate. The tests run the middleware against a Request themselves
// (runRequestMiddleware), so they need none of the Start plugins of vite.config.ts.
import { defineConfig } from "vitest/config";

export default defineConfig({ test: { environment: "node" } });
