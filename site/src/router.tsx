import { createRouter } from "@tanstack/react-router";
import { routeTree } from "./routeTree.gen";

// Every link on the site is a plain <a>: each page is a prerendered
// document, so navigation is a page load and works on any static host.
export const getRouter = () => createRouter({ routeTree, defaultPreload: false, scrollRestoration: false });
