import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import viteReact from "@vitejs/plugin-react";
import { nitro } from "nitro/vite";
import { defineConfig } from "vite";

export default defineConfig({
  // The dev server listens on PORT (default 3030), the same variable the
  // issuer, the accepted Origin and the JWK Set URL are derived from.
  server: { port: Number(process.env.PORT ?? 3030), strictPort: true },
  resolve: { tsconfigPaths: true },
  // Load-bearing. latticegate's Node.js build reads its .wasm file from disk.
  // Inlined by the SSR build (the default for a workspace package), the file
  // is not copied and a relocated .output fails on first use. Kept external
  // here, Nitro's bundler emits it as .output/server/assets/*.wasm, so the
  // build runs without node_modules.
  ssr: { external: ["latticegate"] },
  plugins: [tanstackStart(), nitro({ plugins: ["./src/nitro/check-config.ts"] }), viteReact()],
});
