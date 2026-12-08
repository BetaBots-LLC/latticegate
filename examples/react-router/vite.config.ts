// Written by create-latticegate: React Router's own plugin, and the port the issuer URL names.
import { reactRouter } from "@react-router/dev/vite";
import { defineConfig } from "vite";

export default defineConfig({
  server: { port: Number(process.env.PORT ?? 5173), strictPort: true },
  plugins: [reactRouter()],
});
