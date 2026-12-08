// Written by create-latticegate: a page, the protected route and the issuer's JWK Set.
import { index, type RouteConfig, route } from "@react-router/dev/routes";

export default [
  index("routes/home.tsx"),
  route("api/orders", "routes/api.orders.ts"),
  route(".well-known/jwks.json", "routes/jwks.ts"),
] satisfies RouteConfig;
