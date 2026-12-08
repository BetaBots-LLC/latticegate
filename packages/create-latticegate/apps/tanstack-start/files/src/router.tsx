// Written by create-latticegate. routeTree.gen.ts is written by TanStack Start's plugin when the dev
// server or the build starts.
import { createRouter } from "@tanstack/react-router";
import { routeTree } from "./routeTree.gen";

export const getRouter = () => createRouter({ routeTree, scrollRestoration: true });
