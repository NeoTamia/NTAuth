// Composition of the lot plugins (frozen after the socle). Lots fill their own plugin; only the
// integrator edits this file, for example to wire the real AccessTokenVerifier of L4 into L3.
// L5 (@neotamia/elysia-auth) and L6 (web) expose no API route.
import { Elysia } from "elysia";
import { auditRoutes } from "./audit";
import type { RouteDependencies } from "./dependencies";
import { iamRoutes } from "./iam";
import { identityRoutes } from "./identity";
import { oauthRoutes } from "./oauth";
import { organizationRoutes } from "./organizations";
import { userRoutes } from "./users";

export function createRoutes(deps: RouteDependencies) {
  return new Elysia({ name: "ntauth.routes" })
    .use(identityRoutes(deps)) // L1
    .use(organizationRoutes(deps)) // L2
    .use(userRoutes(deps)) // L2
    .use(auditRoutes(deps)) // L2
    .use(iamRoutes(deps)) // L3
    .use(oauthRoutes(deps)); // L4
}

export type { RouteDependencies } from "./dependencies";
