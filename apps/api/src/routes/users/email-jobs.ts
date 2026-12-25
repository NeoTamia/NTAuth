// Failed email jobs for the platform administration home (NTAUTH-132), elevated platform admins
// only (SEC-26). Like the other platform reads (`GET /users`), the read itself is not audited; a
// refused attempt is, by the global error hook.
import { EmailJobPageSchema, EmailJobQuerySchema } from "@neotamia/ntauth-contracts";
import { listEmailJobFailures } from "@neotamia/ntauth-database/repositories/email-jobs";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";

export function emailJobRoutes(deps: RouteDependencies) {
  const { db, guards, keyring } = deps;
  return new Elysia({ name: "ntauth.routes.users.email-jobs" }).get(
    "/email-jobs",
    { query: EmailJobQuerySchema, response: { 200: EmailJobPageSchema }, detail: routeAccess("PA") },
    async ({ request, query }) => {
      await guards.requirePlatformAdmin(request);
      return listEmailJobFailures(db, keyring, query);
    }
  );
}
