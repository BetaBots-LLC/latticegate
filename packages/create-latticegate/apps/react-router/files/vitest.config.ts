// Written by create-latticegate. The tests call the loader themselves, as React Router does, so they
// need none of the plugins of vite.config.ts.
import { defineConfig } from "vitest/config";

export default defineConfig({ test: { environment: "node" } });
