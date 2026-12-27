// Organization groups and their members (spec 1.5, Org:admin). Membership changes invalidate the
// member; deleting a group invalidates the whole organization (its attachments disappear).
import {
  ApiProblemSchema,
  CreateGroupSchema,
  CursorQuerySchema,
  GroupMemberPageSchema,
  GroupMemberParamsSchema,
  GroupMemberSchema,
  GroupPageSchema,
  GroupParamsSchema,
  GroupSchema,
  OrganizationParamsSchema,
  UpdateGroupSchema,
} from "@neotamia/ntauth-contracts";
import {
  addGroupMember,
  createGroup,
  deleteGroup,
  getGroup,
  groupOrganization,
  listGroupMembers,
  listGroups,
  removeGroupMember,
  renameGroup,
} from "@neotamia/ntauth-database/repositories/iam";
import { Elysia } from "elysia";
import { routeAccess } from "../../http/guards";
import type { RouteDependencies } from "../dependencies";
import { actorOf, mutateInOrganization, problems, requireOrgAdmin, scopeOrNotFound } from "./support";

export function groupRoutes(deps: RouteDependencies) {
  const { guards, db } = deps;

  async function groupAdmin(
    request: Request,
    groupId: string,
    action: "iam.group.updated" | "iam.group.deleted" | "iam.group.member_added" | "iam.group.member_removed"
  ) {
    await guards.requireSession(request);
    const organizationId = await scopeOrNotFound(groupOrganization(db, groupId));
    return requireOrgAdmin(deps, request, organizationId, { action, resourceType: "iam_group", resourceId: groupId });
  }

  return new Elysia({ name: "ntauth.routes.iam.groups" })
    .get(
      "/organizations/:orgId/groups",
      {
        params: OrganizationParamsSchema,
        query: CursorQuerySchema,
        response: { 200: GroupPageSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await guards.requireOrgRole(request, params.orgId, "admin");
        return listGroups(db, params.orgId, query);
      }
    )
    .post(
      "/organizations/:orgId/groups",
      {
        params: OrganizationParamsSchema,
        body: CreateGroupSchema,
        response: { 201: GroupSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body, set }) => {
        const access = await requireOrgAdmin(deps, request, params.orgId, {
          action: "iam.group.created",
          resourceType: "iam_group",
        });
        const group = await mutateInOrganization(deps, access, tx =>
          createGroup(tx, actorOf(request, access), params.orgId, body)
        );
        set.status = 201;
        return group;
      }
    )
    .get(
      "/groups/:groupId",
      {
        params: GroupParamsSchema,
        // Only the 404 is documented: the group page shows "not found" on it (docs/v2/app-type.md).
        response: { 200: GroupSchema, 404: ApiProblemSchema },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params }) => {
        // Same rights as the organization's group list. An unknown group and a group of an
        // organization the caller is not in both answer 404, so existence does not leak.
        await guards.requireSession(request);
        const group = await scopeOrNotFound(getGroup(db, params.groupId));
        await guards.requireOrgRole(request, group.organizationId, "admin");
        return group;
      }
    )
    .patch(
      "/groups/:groupId",
      {
        params: GroupParamsSchema,
        body: UpdateGroupSchema,
        response: { 200: GroupSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, body }) => {
        const access = await groupAdmin(request, params.groupId, "iam.group.updated");
        // A name is not part of any effective policy: nothing to invalidate.
        return mutateInOrganization(deps, access, tx =>
          renameGroup(tx, actorOf(request, access), params.groupId, body)
        );
      }
    )
    .delete(
      "/groups/:groupId",
      { params: GroupParamsSchema, response: problems, detail: routeAccess("Org:admin") },
      async ({ request, params, set }) => {
        const access = await groupAdmin(request, params.groupId, "iam.group.deleted");
        await mutateInOrganization(
          deps,
          access,
          tx => deleteGroup(tx, actorOf(request, access), params.groupId),
          ({ organizationId }) => [{ kind: "group", organizationId, groupId: params.groupId }]
        );
        set.status = 204;
        return null;
      }
    )
    .get(
      "/groups/:groupId/members",
      {
        params: GroupParamsSchema,
        query: CursorQuerySchema,
        response: { 200: GroupMemberPageSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params, query }) => {
        await guards.requireSession(request);
        const organizationId = await scopeOrNotFound(groupOrganization(db, params.groupId));
        await guards.requireOrgRole(request, organizationId, "admin");
        return listGroupMembers(db, params.groupId, query);
      }
    )
    .put(
      "/groups/:groupId/members/:userId",
      {
        params: GroupMemberParamsSchema,
        response: { 200: GroupMemberSchema, ...problems },
        detail: routeAccess("Org:admin"),
      },
      async ({ request, params }) => {
        const access = await groupAdmin(request, params.groupId, "iam.group.member_added");
        const result = await mutateInOrganization(
          deps,
          access,
          tx => addGroupMember(tx, actorOf(request, access), params.groupId, params.userId),
          ({ organizationId }) => [{ kind: "member", organizationId, userId: params.userId }]
        );
        return result.member;
      }
    )
    .delete(
      "/groups/:groupId/members/:userId",
      { params: GroupMemberParamsSchema, response: problems, detail: routeAccess("Org:admin") },
      async ({ request, params, set }) => {
        const access = await groupAdmin(request, params.groupId, "iam.group.member_removed");
        await mutateInOrganization(
          deps,
          access,
          tx => removeGroupMember(tx, actorOf(request, access), params.groupId, params.userId),
          ({ organizationId }) => [{ kind: "member", organizationId, userId: params.userId }]
        );
        set.status = 204;
        return null;
      }
    );
}
