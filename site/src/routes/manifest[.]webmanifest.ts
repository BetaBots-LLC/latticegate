import { createFileRoute } from "@tanstack/react-router";
import { colours } from "~/brand/colours";
import { landingPage } from "~/meta/pages";

const manifest = {
  name: "latticegate",
  short_name: "latticegate",
  description: landingPage.description,
  start_url: "/",
  scope: "/",
  display: "browser",
  background_color: colours.light.paper,
  theme_color: colours.light.paper,
  icons: [
    { src: "/favicon.svg", sizes: "any", type: "image/svg+xml" },
    { src: "/icon-192.png", sizes: "192x192", type: "image/png" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png" },
  ],
};

export const Route = createFileRoute("/manifest.webmanifest")({
  server: {
    handlers: {
      GET: () =>
        new Response(`${JSON.stringify(manifest, null, 2)}\n`, {
          headers: { "Content-Type": "application/manifest+json; charset=utf-8" },
        }),
    },
  },
});
