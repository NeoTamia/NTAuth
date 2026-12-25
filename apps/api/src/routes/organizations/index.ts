// Owned by lot L2: organizations, members and invitations. Empty plugin until the lot fills it; keep the name and the factory
// signature, registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";

export function organizationRoutes(_deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.organizations", prefix: "/api/v1" });
}
