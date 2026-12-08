// Written by create-latticegate. The tests call the middleware themselves, as Astro does.
import { defineConfig } from "vitest/config";

export default defineConfig({ test: { environment: "node" } });
