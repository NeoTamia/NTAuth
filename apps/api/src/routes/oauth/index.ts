// Owned by lot L4: OAuth clients, signing keys, authorization context. Empty plugin until the lot fills it; keep the name and the factory
// signature, registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";

export function oauthRoutes(_deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.oauth", prefix: "/api/v1" });
}
