// Owned by lot L2: platform user administration (spec 1.5). Every route requires an elevated
// platform administrator (SEC-26); lifecycle rules live in the users repository. The outbox's failed
// email jobs (NTAUTH-132) are a platform read of the same plugin.
import {
  EmptyBodySchema,
  PlatformRoleParamsSchema,
  RevokedSessionsSchema,
  UpdateUserStatusSchema,
  UserDetailSchema,
  UserListQuerySchema,
  UserPageSchema,
  UserParamsSchema,
} from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import {
  deleteUser,
  getUserDetail,
  grantPlatformRole,
  listUsers,
  revokePlatformRole,
  revokeUserSessions,
  setUserStatus,
} from "@neotamia/ntauth-database/repositories/users";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";
import { emailJobRoutes } from "./email-jobs";
import { publishInvalidations, requestActor } from "../organizations/support";

const NoContent = { 204: Type.Undefined() };

export function userRoutes(deps: RouteDependencies) {
  const { db, guards, clock } = deps;

  return new Elysia({ name: "ntauth.routes.users", prefix: "/api/v1" })
    .use(emailJobRoutes(deps))
    .get(
      "/users",
      { query: UserListQuerySchema, response: UserPageSchema, detail: routeAccess("PA") },
      async ({ request, query }) => {
        await guards.requirePlatformAdmin(request);
        return listUsers(db, { ...query, now: clock.now() });
      }
    )
    .get(
      "/users/:userId",
      { params: UserParamsSchema, response: UserDetailSchema, detail: routeAccess("PA") },
      async ({ request, params }) => {
        await guards.requirePlatformAdmin(request);
        const detail = await getUserDetail(db, params.userId, clock.now());
        if (!detail) throw new DomainError("NOT_FOUND");
        return detail;
      }
    )
    .patch(
      "/users/:userId/status",
      { params: UserParamsSchema, body: UpdateUserStatusSchema, response: UserDetailSchema, detail: routeAccess("PA") },
      async ({ request, params, body }) => {
        const actor = await guards.requirePlatformAdmin(request);
        const { user, invalidations } = await setUserStatus(db, {
          actor: requestActor(request, actor),
          userId: params.userId,
          status: body.status,
          now: clock.now(),
        });
        await publishInvalidations(deps, invalidations);
        return user;
      }
    )
    .delete(
      "/users/:userId",
      { params: UserParamsSchema, response: NoContent, detail: routeAccess("PA") },
      async ({ request, params, status }) => {
        const actor = await guards.requirePlatformAdmin(request);
        const { invalidations } = await deleteUser(db, {
          actor: requestActor(request, actor),
          userId: params.userId,
          now: clock.now(),
        });
        await publishInvalidations(deps, invalidations);
        return status(204, undefined);
      }
    )
    .post(
      "/users/:userId/sessions/revoke",
      { params: UserParamsSchema, body: EmptyBodySchema, response: RevokedSessionsSchema, detail: routeAccess("PA") },
      async ({ request, params }) => {
        const actor = await guards.requirePlatformAdmin(request);
        const revoked = await revokeUserSessions(db, { actor: requestActor(request, actor), userId: params.userId });
        return { revokedSessions: revoked.revokedSessions, revokedRefreshTokens: revoked.revokedRefreshFamilies };
      }
    )
    .put(
      "/users/:userId/platform-roles/:role",
      { params: PlatformRoleParamsSchema, body: EmptyBodySchema, response: NoContent, detail: routeAccess("PA") },
      async ({ request, params, status }) => {
        const actor = await guards.requirePlatformAdmin(request);
        await grantPlatformRole(db, { actor: requestActor(request, actor), userId: params.userId, role: params.role });
        return status(204, undefined);
      }
    )
    .delete(
      "/users/:userId/platform-roles/:role",
      { params: PlatformRoleParamsSchema, response: NoContent, detail: routeAccess("PA") },
      async ({ request, params, status }) => {
        const actor = await guards.requirePlatformAdmin(request);
        await revokePlatformRole(db, { actor: requestActor(request, actor), userId: params.userId, role: params.role });
        return status(204, undefined);
      }
    );
}
