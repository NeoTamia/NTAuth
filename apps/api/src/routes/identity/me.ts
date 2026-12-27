// GET and PATCH /api/v1/me (spec 1.5, lot L1).
import { MeSchema, UpdateMeSchema } from "@neotamia/ntauth-contracts";
import { withTransaction } from "@neotamia/ntauth-database";
import { getMe, updateMyName } from "@neotamia/ntauth-database/repositories/identity";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";

export function meRoutes(deps: RouteDependencies) {
  const { db, guards, clock } = deps;
  return new Elysia({ name: "ntauth.routes.identity.me" })
    .get("/me", { response: { 200: MeSchema }, detail: routeAccess("Session") }, async ({ request }) => {
      const actor = await guards.requireSession(request);
      return getMe(db, { userId: actor.userId, elevatedUntil: actor.elevatedUntil }, clock.now());
    })
    .patch(
      "/me",
      { body: UpdateMeSchema, response: { 200: MeSchema }, detail: routeAccess("Session") },
      async ({ request, body }) => {
        const actor = await guards.requireSession(request);
        const now = clock.now();
        await withTransaction(db, tx =>
          updateMyName(tx, { userId: actor.userId, name: body.name }, { now, requestId: requestIdOf(request) })
        );
        return getMe(db, { userId: actor.userId, elevatedUntil: actor.elevatedUntil }, now);
      }
    );
}
