import { QueryClient } from "@tanstack/react-query";
import { createRouter } from "@tanstack/react-router";
import { setupRouterSsrQueryIntegration } from "@tanstack/react-router-ssr-query";
import { routeTree } from "./routeTree.gen";

export const getRouter = () => {
  // One QueryClient per router: Start makes a router per SSR request, so no
  // reader's session data can leak into another reader's HTML.
  const queryClient = new QueryClient();
  const router = createRouter({ routeTree, context: { queryClient }, scrollRestoration: true });
  setupRouterSsrQueryIntegration({ router, queryClient });
  return router;
};
