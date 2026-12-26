// Owned by lot L1: identity (me, passwords, MFA). Keep the name and the factory signature,
// registry.ts composes it.
import { Elysia } from "elysia";
import type { RouteDependencies } from "../dependencies";
import { meRoutes } from "./me";
import { mfaRoutes } from "./mfa";
import { passwordRoutes } from "./passwords";

export function identityRoutes(deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes.identity", prefix: "/api/v1" })
    .use(meRoutes(deps))
    .use(passwordRoutes(deps))
    .use(mfaRoutes(deps));
}
