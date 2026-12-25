// Owned by lot L2: audit reads and export. Empty plugin until the lot fills it; keep the name and the factory
// signature, registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";

export function auditRoutes(_deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.audit", prefix: "/api/v1" });
}
