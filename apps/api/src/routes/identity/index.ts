// Owned by lot L1: identity (me, passwords, MFA). Empty plugin until the lot fills it; keep the name and the factory
// signature, registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";

export function identityRoutes(_deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.identity", prefix: "/api/v1" });
}
