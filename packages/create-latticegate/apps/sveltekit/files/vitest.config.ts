// Written by create-latticegate. The tests call the hook themselves, as SvelteKit does, so they need
// none of the plugins of vite.config.ts.
import { defineConfig } from "vitest/config";

export default defineConfig({ test: { environment: "node" } });
