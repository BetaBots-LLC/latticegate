// The kit's route, a resource route (a loader and an action, no component).
import { type RouteConfig, route } from "@react-router/dev/routes";

export default [route("api/orders", "routes/api.orders.ts")] satisfies RouteConfig;
