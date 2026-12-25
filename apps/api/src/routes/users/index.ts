// Owned by lot L2: platform user administration. Empty plugin until the lot fills it; keep the name and the factory
// signature, registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";

export function userRoutes(_deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.users", prefix: "/api/v1" });
}
