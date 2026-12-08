// Written by create-latticegate: SvelteKit's own plugin, and the port the issuer URL names.
import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

export default defineConfig({
  server: { port: Number(process.env.PORT ?? 5173), strictPort: true },
  plugins: [sveltekit()],
});
