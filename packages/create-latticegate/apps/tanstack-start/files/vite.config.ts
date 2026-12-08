// Written by create-latticegate: TanStack Start's own plugins, and the port the issuer URL names.
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import viteReact from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  server: { port: Number(process.env.PORT ?? 3000), strictPort: true },
  plugins: [tanstackStart(), viteReact()],
});
