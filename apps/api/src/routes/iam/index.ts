// Owned by lot L3: services, catalogue, grants, groups, policies, attachments, effective policies. Empty plugin until the lot fills it; keep the name and the factory
// signature, registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";

export function iamRoutes(_deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.iam", prefix: "/api/v1" });
}
