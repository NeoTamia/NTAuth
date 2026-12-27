// Owned by lot L2: organizations, members and invitations (spec 1.5). Guards give the coarse access
// (session, Org:admin, PA); the repositories apply the owner/admin rules under a row lock (SEC-12).
import {
  AcceptedInvitationSchema,
  AcceptInvitationSchema,
  CreateInvitationSchema,
  CreateOrganizationSchema,
  InvitationPageSchema,
  InvitationParamsSchema,
  InvitationPreviewSchema,
  InvitationQuerySchema,
  InvitationSchema,
  InvitationTokenSchema,
  MemberPageSchema,
  MemberParamsSchema,
  MemberQuerySchema,
  MemberSchema,
  OrganizationListQuerySchema,
  OrganizationPageSchema,
  OrganizationParamsSchema,
  OrganizationSchema,
  UpdateMemberSchema,
  UpdateOrganizationSchema,
} from "@neotamia/ntauth-contracts";
import { DomainError } from "@neotamia/ntauth-database";
import {
  acceptInvitation,
  cancelInvitation,
  createInvitation,
  createOrganization,
  findInvitationOrganization,
  getOrganization,
  invitationNeedsAccount,
  listInvitations,
  listMembers,
  listOrganizations,
  previewInvitation,
  removeMember,
  updateMember,
  updateOrganization,
} from "@neotamia/ntauth-database/repositories/organizations";
import { Elysia } from "elysia";
import { Type } from "typebox";
import { routeAccess } from "../../http/guards";
import { requestIdOf } from "../../http/request-context";
import type { RouteDependencies } from "../dependencies";
import { organizationActor, publishInvalidations, requestActor } from "./support";

const NoContent = { 204: Type.Undefined() };

export function organizationRoutes(deps: RouteDependencies) {
  const { db, guards, clock } = deps;

  return (
    new Elysia({ name: "ntauth.routes.organizations", prefix: "/api/v1" })
      // PA (elevated): every organization; anyone else: those they own or administer.
      .get(
        "/organizations",
        { query: OrganizationListQuerySchema, response: OrganizationPageSchema, detail: routeAccess("Session") },
        async ({ request, query }) => {
          const actor = await guards.requireSession(request);
          const all = actor.platformAdmin && guards.isElevated(actor);
          return listOrganizations(db, {
            ...query,
            scope: all ? { kind: "all" } : { kind: "administered", userId: actor.userId },
          });
        }
      )
      .post(
        "/organizations",
        { body: CreateOrganizationSchema, response: { 201: OrganizationSchema }, detail: routeAccess("PA") },
        async ({ request, body, status }) => {
          const actor = await guards.requirePlatformAdmin(request);
          return status(201, await createOrganization(db, { actor: requestActor(request, actor), ...body }));
        }
      )
      .get(
        "/organizations/:orgId",
        { params: OrganizationParamsSchema, response: OrganizationSchema, detail: routeAccess("Org:admin") },
        async ({ request, params }) => {
          await guards.requireOrgRole(request, params.orgId, "admin");
          const organization = await getOrganization(db, params.orgId);
          if (!organization) throw new DomainError("NOT_FOUND");
          return organization;
        }
      )
      // `name`: owner; `status`: elevated platform administrator (rules checked by the repository).
      .patch(
        "/organizations/:orgId",
        {
          params: OrganizationParamsSchema,
          body: UpdateOrganizationSchema,
          response: OrganizationSchema,
          detail: routeAccess("Org:admin"),
        },
        async ({ request, params, body }) => {
          const access = await guards.requireOrgRole(request, params.orgId, "admin");
          const { organization, invalidations } = await updateOrganization(db, {
            actor: organizationActor(deps, request, access),
            organizationId: params.orgId,
            name: body.name,
            status: body.status,
          });
          await publishInvalidations(deps, invalidations);
          return organization;
        }
      )
      .get(
        "/organizations/:orgId/members",
        {
          params: OrganizationParamsSchema,
          query: MemberQuerySchema,
          response: MemberPageSchema,
          detail: routeAccess("Org:admin"),
        },
        async ({ request, params, query }) => {
          await guards.requireOrgRole(request, params.orgId, "admin");
          return listMembers(db, params.orgId, query);
        }
      )
      .patch(
        "/organizations/:orgId/members/:userId",
        {
          params: MemberParamsSchema,
          body: UpdateMemberSchema,
          response: MemberSchema,
          detail: routeAccess("Org:admin"),
        },
        async ({ request, params, body }) => {
          const access = await guards.requireOrgRole(request, params.orgId, "admin");
          const { result, invalidations } = await updateMember(db, {
            actor: organizationActor(deps, request, access),
            organizationId: params.orgId,
            userId: params.userId,
            role: body.role,
            status: body.status,
          });
          await publishInvalidations(deps, invalidations);
          return result;
        }
      )
      .delete(
        "/organizations/:orgId/members/:userId",
        { params: MemberParamsSchema, response: NoContent, detail: routeAccess("Org:admin") },
        async ({ request, params, status }) => {
          const access = await guards.requireOrgRole(request, params.orgId, "admin");
          const { invalidations } = await removeMember(db, {
            actor: organizationActor(deps, request, access),
            organizationId: params.orgId,
            userId: params.userId,
          });
          await publishInvalidations(deps, invalidations);
          return status(204, undefined);
        }
      )
      .get(
        "/organizations/:orgId/invitations",
        {
          params: OrganizationParamsSchema,
          query: InvitationQuerySchema,
          response: InvitationPageSchema,
          detail: routeAccess("Org:admin"),
        },
        async ({ request, params, query }) => {
          await guards.requireOrgRole(request, params.orgId, "admin");
          return listInvitations(db, params.orgId, { ...query, now: clock.now() });
        }
      )
      // Owners only for an `owner` invitation (repository rule).
      .post(
        "/organizations/:orgId/invitations",
        {
          params: OrganizationParamsSchema,
          body: CreateInvitationSchema,
          response: { 201: InvitationSchema },
          detail: routeAccess("Org:admin"),
        },
        async ({ request, params, body, status }) => {
          const access = await guards.requireOrgRole(request, params.orgId, "admin");
          const { invitation } = await createInvitation(db, deps.keyring, {
            actor: organizationActor(deps, request, access),
            organizationId: params.orgId,
            email: body.email,
            role: body.role,
            now: clock.now(),
            publicOrigin: deps.publicOrigin,
          });
          return status(201, invitation);
        }
      )
      .delete(
        "/invitations/:invitationId",
        { params: InvitationParamsSchema, response: NoContent, detail: routeAccess("Org:admin") },
        async ({ request, params, status }) => {
          const organizationId = await findInvitationOrganization(db, params.invitationId);
          if (!organizationId) throw new DomainError("NOT_FOUND");
          const access = await guards.requireOrgRole(request, organizationId, "admin");
          await cancelInvitation(db, {
            actor: organizationActor(deps, request, access),
            invitationId: params.invitationId,
            now: clock.now(),
          });
          return status(204, undefined);
        }
      )
      // Public: the token travels in the body (taken from the link's fragment), never in a URL.
      .post(
        "/invitations/preview",
        {
          body: InvitationTokenSchema,
          response: InvitationPreviewSchema,
          // Reads the invitation behind the token: nothing changes, so nothing is audited.
          detail: { ...routeAccess("Public"), "x-ntauth-audit": "none" },
        },
        async ({ body }) => previewInvitation(db, body.token, clock.now())
      )
      .post(
        "/invitations/accept",
        { body: AcceptInvitationSchema, response: AcceptedInvitationSchema, detail: routeAccess("Public") },
        async ({ request, body }) => {
          const now = clock.now();
          // Validate the token before hashing a password: an invalid token costs no scrypt work.
          const needsAccount = await invitationNeedsAccount(db, body.token, now);
          if (!needsAccount && (body.name !== undefined || body.password !== undefined)) {
            throw new DomainError("VALIDATION_ERROR", {
              issues: [
                {
                  path: body.password === undefined ? "body:/name" : "body:/password",
                  code: "account_exists",
                  message: "The account already exists",
                },
              ],
            });
          }
          const passwordHash =
            needsAccount && body.password !== undefined
              ? await (await deps.auth.$context).password.hash(body.password)
              : undefined;
          const accepted = await acceptInvitation(db, {
            token: body.token,
            name: body.name,
            passwordHash,
            now,
            requestId: requestIdOf(request),
          });
          return { organizationId: accepted.organizationId, next: "/sign-in" as const };
        }
      )
  );
}
