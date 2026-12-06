import { StartClient } from "@tanstack/react-start/client";
import { StrictMode } from "react";
import { hydrateRoot } from "react-dom/client";
import { installEnhancements } from "./enhance";

// Static parts of each page (article bodies, most landing sections) sit in
// <Hydrate when={never()}> boundaries and keep their server HTML; React
// hydrates only the interactive parts: search, the navigation sheet, the
// quick-start tabs and the FAQ.
installEnhancements();
hydrateRoot(
  document,
  <StrictMode>
    <StartClient />
  </StrictMode>,
);
