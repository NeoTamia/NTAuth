// In-memory adapter of the NTAuth API for the web tests (spec 6.3, L6): it answers the Eden client
// and the Better Auth endpoints with contract-shaped data, RFC 9457 problems and the global
// behaviours the pages rely on (401, 428, step-up, 429). Component tests call `handle()` through a
// stubbed fetch; the browser tests serve the same handler with Bun (tests/support/fake-server.ts).
// It is a stand-in until the integration phase (6.4) runs the browser tests against the real API.
import {
  PROBLEMS,
  type AuditEvent,
  type CatalogEntry,
  type Member,
  type ProblemCode,
} from "@neotamia/ntauth-contracts";
import type { CreateOAuthClientBody } from "../../app/lib/api/contract";
import { validatePolicyDocument } from "@neotamia/permissions";
import {
  createWorld,
  FAKE_PASSWORD,
  FAKE_SIGNATURE,
  FAKE_TOTP,
  type FakeSession,
  type FakeUser,
  type FakeWorld,
  type Scenario,
} from "./fixtures";

const SESSION_COOKIE = "fake.session";

interface Context {
  request: Request;
  url: URL;
  params: Record<string, string>;
  body: Record<string, unknown>;
  session: FakeSession | undefined;
  user: FakeUser | undefined;
}

type Handler = (context: Context) => Response | Promise<Response>;

interface Failure {
  method: string;
  path: string;
  status: number;
  code?: ProblemCode;
  retryAfterSeconds?: number;
  times: number;
}

export interface FakeApiOptions {
  scenario?: Scenario;
  /** Treats a request without session cookie as coming from this user (component tests). */
  autoSessionUserId?: string;
}

let counter = 0;
const id = () => {
  counter += 1;
  return `6c0d1e2f-3a4b-4c5d-8e6f-${String(counter).padStart(12, "0")}`;
};

function problem(
  code: ProblemCode,
  extra: Record<string, unknown> = {},
  headers: Record<string, string> = {}
): Response {
  const { status, title } = PROBLEMS[code];
  return Response.json(
    { type: code.toLowerCase().replaceAll("_", "-"), code, title, status, requestId: id(), ...extra },
    { status, headers: { "content-type": "application/problem+json", ...headers } }
  );
}

const json = (body: unknown, status = 200) => Response.json(body, { status });

/** What the real API answers on /api/v1/oauth/* for an altered or expired signed request (lot L4). */
const OAUTH_QUERY_INVALID = {
  issues: [{ path: "/oauthQuery", code: "oauth_query", message: "The authorization request is invalid or expired" }],
};
const noContent = () => new Response(null, { status: 204 });

function page<T>(items: T[], url: URL): Response {
  const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") ?? 50)));
  const offset = Math.max(0, Number(url.searchParams.get("cursor") ?? 0));
  const slice = items.slice(offset, offset + limit);
  return json({ items: slice, nextCursor: offset + limit < items.length ? String(offset + limit) : null });
}

function matches(value: string | null | undefined, query: string | null): boolean {
  return !query || (value ?? "").toLowerCase().includes(query.toLowerCase());
}

export function createFakeApi(options: FakeApiOptions = {}) {
  let world: FakeWorld = createWorld(options.scenario);
  let failures: Failure[] = [];
  let autoSessionUserId = options.autoSessionUserId;
  const routes: { method: string; pattern: RegExp; keys: string[]; handler: Handler }[] = [];

  function route(method: string, path: string, handler: Handler) {
    const keys: string[] = [];
    const pattern = new RegExp(
      `^${path.replace(/:([A-Za-z]+)/g, (_, key: string) => {
        keys.push(key);
        return "([^/]+)";
      })}$`
    );
    routes.push({ method, pattern, keys, handler });
  }

  const userById = (userId: string) => world.users.find(user => user.id === userId);
  const isPlatformAdmin = (user: FakeUser | undefined) => Boolean(user?.platformRoles.includes("platform_admin"));
  const elevated = (session: FakeSession | undefined) =>
    Boolean(session?.elevatedUntil && session.elevatedUntil.getTime() > Date.now());
  const membershipOf = (orgId: string, userId: string) =>
    world.memberships.find(entry => entry.organizationId === orgId && entry.userId === userId);

  function requireSession(context: Context): Response | undefined {
    return context.user ? undefined : problem("AUTHENTICATION_REQUIRED");
  }

  /** PA routes: enrollment first (428), then elevation (403 MFA_CHALLENGE_REQUIRED). */
  function requirePlatformAdmin(context: Context): Response | undefined {
    const missing = requireSession(context);
    if (missing) return missing;
    if (!isPlatformAdmin(context.user)) return problem("FORBIDDEN");
    if (context.user?.mfaState !== "verified") return problem("MFA_ENROLLMENT_REQUIRED");
    if (!elevated(context.session)) return problem("MFA_CHALLENGE_REQUIRED");
    return undefined;
  }

  /** Org:admin: owner or admin of the organization, or an elevated platform admin; 404 otherwise. */
  function requireOrgAdmin(
    context: Context,
    orgId: string,
    minimum: "admin" | "owner" = "admin"
  ): Response | undefined {
    const missing = requireSession(context);
    if (missing) return missing;
    if (!world.organizations.some(org => org.id === orgId)) return problem("NOT_FOUND");
    const membership = membershipOf(orgId, context.user?.id ?? "");
    const roleOk =
      membership?.status === "active" &&
      (membership.role === "owner" || (minimum === "admin" && membership.role === "admin"));
    if (roleOk) return undefined;
    if (isPlatformAdmin(context.user)) {
      if (context.user?.mfaState !== "verified") return problem("MFA_ENROLLMENT_REQUIRED");
      return elevated(context.session) ? undefined : problem("MFA_CHALLENGE_REQUIRED");
    }
    return membership?.status === "active" ? problem("FORBIDDEN") : problem("NOT_FOUND");
  }

  function memberView(entry: FakeWorld["memberships"][number]): Member {
    const user = userById(entry.userId) as FakeUser;
    return {
      userId: user.id,
      email: user.email,
      name: user.name,
      role: entry.role,
      status: entry.status,
      userStatus: user.status,
      joinedAt: entry.joinedAt,
      updatedAt: entry.updatedAt,
    };
  }

  const organizationView = (org: FakeWorld["organizations"][number]) => ({
    ...org,
    memberCount: world.memberships.filter(entry => entry.organizationId === org.id && entry.status !== "removed")
      .length,
  });
  const groupView = (group: FakeWorld["groups"][number]) => ({
    ...group,
    memberCount: world.groupMembers.filter(entry => entry.groupId === group.id).length,
  });
  const policyView = (policy: FakeWorld["policies"][number]) => ({
    ...policy,
    attachmentCount: world.attachments.filter(entry => entry.policyId === policy.id).length,
  });

  function me(user: FakeUser, session: FakeSession | undefined) {
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      platformRoles: user.platformRoles,
      memberships: world.memberships
        .filter(entry => entry.userId === user.id && entry.status !== "removed")
        .map(entry => {
          const org = world.organizations.find(candidate => candidate.id === entry.organizationId);
          return {
            organizationId: entry.organizationId,
            organizationName: org?.name ?? "",
            organizationSlug: org?.slug ?? "",
            role: entry.role,
            status: entry.status,
          };
        }),
      mfa: {
        state: user.mfaState,
        enrolledAt: user.mfaState === "verified" ? user.mfaEnrolledAt : null,
        elevatedUntil: elevated(session) ? session?.elevatedUntil : null,
        lockedUntil: null,
      },
      serviceOwnerOf: world.services.filter(service => service.owner.userId === user.id).map(service => service.key),
    };
  }

  function record(
    context: Context,
    action: string,
    organizationId: string | null,
    outcome: AuditEvent["outcome"] = "success"
  ) {
    world.audit.unshift({
      id: id(),
      createdAt: new Date(),
      requestId: id(),
      actor: { type: "user", userId: context.user?.id ?? null, label: context.user?.email ?? null, clientId: null },
      action,
      outcome,
      resourceType: action.split(".")[0] ?? "unknown",
      resourceId: null,
      organizationId,
      service: null,
      metadata: {},
    });
  }

  // --- OAuth helpers -------------------------------------------------------------------------
  function verifySignedQuery(query: string): URLSearchParams | undefined {
    const params = new URLSearchParams(query);
    if (params.get("sig") !== FAKE_SIGNATURE) return undefined;
    if (Number(params.get("exp")) * 1000 <= Date.now()) return undefined;
    return params;
  }
  const queryKey = (params: URLSearchParams) =>
    `${params.get("client_id")}|${params.get("state")}|${params.get("ba_iat")}`;

  function eligibleOrganizations(userId: string, clientId: string) {
    const client = world.oauthClients.find(entry => entry.clientId === clientId);
    if (!client) return [];
    return world.memberships
      .filter(entry => entry.userId === userId && entry.status === "active")
      .map(entry => ({ entry, org: world.organizations.find(org => org.id === entry.organizationId) }))
      .filter(
        ({ entry, org }) =>
          org?.status === "active" &&
          world.grants.some(
            grant =>
              grant.organizationId === entry.organizationId &&
              grant.user.userId === userId &&
              grant.service === client.service &&
              grant.status === "active"
          )
      )
      .map(({ entry, org }) => ({
        id: entry.organizationId,
        name: org?.name ?? "",
        slug: org?.slug ?? "",
        role: entry.role,
      }));
  }

  function clientRedirect(params: URLSearchParams, values: Record<string, string>): string {
    const target = new URL(params.get("redirect_uri") ?? "http://127.0.0.1:58280/rp/callback");
    for (const [key, value] of Object.entries(values)) target.searchParams.set(key, value);
    target.searchParams.set("state", params.get("state") ?? "");
    target.searchParams.set("iss", "http://127.0.0.1:58200/api/auth");
    return target.href;
  }

  // --- Better Auth ---------------------------------------------------------------------------
  route("GET", "/api/auth/get-session", ({ session, user }) =>
    json(
      session && user
        ? {
            user: { id: user.id, email: user.email, name: user.name },
            session: { id: session.id, expiresAt: session.expiresAt },
          }
        : null
    )
  );

  route("POST", "/api/auth/sign-in/email", ({ body, request }) => {
    const oauthQuery = typeof body.oauth_query === "string" ? body.oauth_query : undefined;
    if (oauthQuery && !verifySignedQuery(oauthQuery)) {
      return json({ code: "INVALID_SIGNATURE", message: "invalid signature" }, 400);
    }
    const user = world.users.find(candidate => candidate.email === String(body.email ?? "").toLowerCase());
    if (!user || body.password !== FAKE_PASSWORD || user.status !== "active") {
      return json({ code: "INVALID_EMAIL_OR_PASSWORD", message: "Invalid email or password" }, 401);
    }
    const session: FakeSession = {
      id: id(),
      token: `tok_${id()}`,
      userId: user.id,
      userAgent: request.headers.get("user-agent") ?? "",
      createdAt: new Date(),
      updatedAt: new Date(),
      expiresAt: new Date(Date.now() + 7 * 24 * 3600_000),
      elevatedUntil: null,
    };
    world.sessions.push(session);
    const headers = { "set-cookie": `${SESSION_COOKIE}=${session.token}; Path=/; HttpOnly; SameSite=Lax` };
    const redirect = oauthQuery ? { redirect: true, url: `/select-organization?${oauthQuery}` } : { redirect: false };
    return Response.json({ ...redirect, token: session.token }, { headers });
  });

  route("POST", "/api/auth/sign-out", ({ session }) => {
    world.sessions = world.sessions.filter(entry => entry !== session);
    return Response.json({ success: true }, { headers: { "set-cookie": `${SESSION_COOKIE}=; Path=/; Max-Age=0` } });
  });

  route("GET", "/api/auth/list-sessions", context => {
    if (!context.user) return json({ code: "UNAUTHORIZED" }, 401);
    return json(world.sessions.filter(entry => entry.userId === context.user?.id));
  });

  route("POST", "/api/auth/revoke-session", ({ body, user }) => {
    world.sessions = world.sessions.filter(entry => !(entry.userId === user?.id && entry.token === body.token));
    return json({ status: true });
  });

  route("POST", "/api/auth/revoke-other-sessions", ({ session, user }) => {
    world.sessions = world.sessions.filter(entry => entry.userId !== user?.id || entry === session);
    return json({ status: true });
  });

  route("POST", "/api/auth/oauth2/consent", context => {
    const params = verifySignedQuery(String(context.body.oauth_query ?? ""));
    if (!params) return json({ error: "invalid_signature", error_description: "invalid signature" }, 400);
    if (!context.user) return json({ code: "UNAUTHORIZED" }, 401);
    if (context.body.accept !== true) {
      record(context, "oauth.consent.denied", null, "denied");
      return json({
        redirect: true,
        url: clientRedirect(params, { error: "access_denied", error_description: "User denied access" }),
      });
    }
    const selection = world.selections.find(
      entry => entry.userId === context.user?.id && entry.queryKey === queryKey(params)
    );
    if (!selection) return json({ error: "access_denied" }, 400);
    world.consents.push({
      userId: context.user.id,
      clientId: params.get("client_id") ?? "",
      organizationId: selection.organizationId,
    });
    record(context, "oauth.consent.granted", selection.organizationId);
    return json({ redirect: true, url: clientRedirect(params, { code: "fake-authorization-code" }) });
  });

  // --- Identity (L1) -------------------------------------------------------------------------
  route("GET", "/api/v1/me", context => requireSession(context) ?? json(me(context.user as FakeUser, context.session)));
  route("PATCH", "/api/v1/me", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const name = String(context.body.name ?? "").trim();
    if (!name || name.length > 160)
      return problem("VALIDATION_ERROR", { issues: [{ path: "/name", code: "minLength", message: "name" }] });
    (context.user as FakeUser).name = name;
    return json(me(context.user as FakeUser, context.session));
  });
  route("POST", "/api/v1/password/forgot", () => noContent());
  route("POST", "/api/v1/password/reset", ({ body }) => {
    if (!world.resetTokens.includes(String(body.token))) return problem("PASSWORD_RESET_INVALID");
    if (String(body.password ?? "").length < 12)
      return problem("VALIDATION_ERROR", { issues: [{ path: "/password", code: "minLength", message: "password" }] });
    world.resetTokens = world.resetTokens.filter(token => token !== body.token);
    return noContent();
  });
  route("POST", "/api/v1/password/change", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    if (context.body.currentPassword !== FAKE_PASSWORD) return problem("CURRENT_PASSWORD_INVALID");
    if (String(context.body.newPassword ?? "").length < 12) {
      return problem("VALIDATION_ERROR", {
        issues: [{ path: "/newPassword", code: "minLength", message: "newPassword" }],
      });
    }
    world.sessions = world.sessions.filter(entry => entry.userId !== context.user?.id || entry === context.session);
    return noContent();
  });
  route("GET", "/api/v1/mfa/status", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const user = context.user as FakeUser;
    return json({
      state: user.mfaState,
      required: isPlatformAdmin(user),
      enrolledAt: user.mfaState === "verified" ? user.mfaEnrolledAt : null,
      elevatedUntil: elevated(context.session) ? context.session?.elevatedUntil : null,
      lockedUntil: null,
    });
  });
  route("POST", "/api/v1/mfa/enrollment", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const user = context.user as FakeUser;
    if (user.mfaState === "verified" && !elevated(context.session)) return problem("MFA_CHALLENGE_REQUIRED");
    if (context.body.password !== FAKE_PASSWORD) return problem("CURRENT_PASSWORD_INVALID");
    if (user.mfaState !== "verified") user.mfaState = "pending";
    return json({
      otpauthUri: `otpauth://totp/NTAuth:${encodeURIComponent(user.email)}?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=NTAuth`,
      secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
      expiresAt: new Date(Date.now() + 10 * 60_000),
    });
  });
  route("POST", "/api/v1/mfa/enrollment/verify", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    if (context.body.code !== FAKE_TOTP) return problem("MFA_CHALLENGE_INVALID");
    const user = context.user as FakeUser;
    user.mfaState = "verified";
    user.mfaEnrolledAt = new Date();
    return json({ state: "verified" });
  });
  route("POST", "/api/v1/mfa/challenge", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    if (context.body.code === "999999")
      return problem("MFA_LOCKED", { retryAfterSeconds: 90 }, { "retry-after": "90" });
    if (context.body.code !== FAKE_TOTP) return problem("MFA_CHALLENGE_INVALID");
    const until = new Date(Date.now() + 10 * 60_000);
    if (context.session) context.session.elevatedUntil = until;
    return json({ elevatedUntil: until });
  });
  route("DELETE", "/api/v1/users/:userId/mfa", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    if (context.params.userId === context.user?.id) return problem("SELF_MODIFICATION_FORBIDDEN");
    const target = userById(context.params.userId as string);
    if (!target) return problem("NOT_FOUND");
    target.mfaState = "not_enrolled";
    target.mfaEnrolledAt = null;
    return noContent();
  });

  // --- OAuth (L4) ----------------------------------------------------------------------------
  route("GET", "/api/v1/oauth/clients/:clientId/public", ({ params }) => {
    const client = world.oauthClients.find(entry => entry.clientId === params.clientId && !entry.disabled);
    return client
      ? json({ clientId: client.clientId, name: client.name, uri: client.uri, icon: client.icon })
      : problem("NOT_FOUND");
  });
  route("POST", "/api/v1/oauth/authorization-context", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const params = verifySignedQuery(String(context.body.oauthQuery ?? ""));
    if (!params) return problem("VALIDATION_ERROR", OAUTH_QUERY_INVALID);
    const client = world.oauthClients.find(entry => entry.clientId === params.get("client_id"));
    if (!client || client.disabled) return problem("NOT_FOUND");
    const organizations = eligibleOrganizations(context.user?.id ?? "", client.clientId);
    const requested = params.get("organization_id");
    const selection = world.selections.find(
      entry => entry.userId === context.user?.id && entry.queryKey === queryKey(params)
    );
    const selected = selection ? world.organizations.find(org => org.id === selection.organizationId) : undefined;
    return json({
      client: { clientId: client.clientId, name: client.name, uri: client.uri, icon: client.icon },
      scopes: (params.get("scope") ?? "")
        .split(" ")
        .filter(Boolean)
        .map(scope => ({ scope, description: scope })),
      organizations,
      preselectedOrganizationId: requested && organizations.some(org => org.id === requested) ? requested : null,
      selectedOrganization: selected ? { id: selected.id, name: selected.name } : null,
    });
  });
  route("POST", "/api/v1/oauth/organization-selection", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const oauthQuery = String(context.body.oauthQuery ?? "");
    const params = verifySignedQuery(oauthQuery);
    if (!params) return problem("VALIDATION_ERROR", OAUTH_QUERY_INVALID);
    const clientId = params.get("client_id") ?? "";
    const organizationId = String(context.body.organizationId ?? "");
    if (!eligibleOrganizations(context.user?.id ?? "", clientId).some(org => org.id === organizationId)) {
      return problem("ORGANIZATION_CONTEXT_INVALID");
    }
    const key = queryKey(params);
    world.selections = world.selections.filter(entry => !(entry.userId === context.user?.id && entry.queryKey === key));
    world.selections.push({ userId: context.user?.id ?? "", queryKey: key, organizationId });
    record(context, "oauth.organization_selected", organizationId);
    const consented = world.consents.some(
      entry =>
        entry.userId === context.user?.id && entry.clientId === clientId && entry.organizationId === organizationId
    );
    // D9: consent is asked once per (user, client, organization).
    return json({
      redirectTo: consented
        ? clientRedirect(params, { code: "fake-authorization-code" })
        : `/consent?${oauthQuery}&ba_pl=${context.session?.id ?? ""}`,
    });
  });
  route(
    "GET",
    "/api/v1/oauth/signing-keys",
    context => requirePlatformAdmin(context) ?? json({ items: world.signingKeys, nextCursor: null })
  );
  route("GET", "/api/v1/email-jobs", context => {
    const state = context.url.searchParams.get("state");
    return (
      requirePlatformAdmin(context) ??
      page(
        world.emailJobs.filter(job => !state || job.state === state),
        context.url
      )
    );
  });
  route("POST", "/api/v1/oauth/signing-keys/rotate", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const previous = world.signingKeys.find(key => key.active);
    const now = new Date();
    for (const key of world.signingKeys) {
      if (key.active) {
        key.active = false;
        key.expiresAt = new Date(now.getTime() + 24 * 3600_000);
      }
    }
    const kid = `kid-${now.toISOString().slice(0, 10)}-${id().slice(-4)}`;
    world.signingKeys.unshift({ kid, alg: "ES256", createdAt: now, expiresAt: null, active: true });
    return json({ previousKid: previous?.kid ?? null, currentKid: kid });
  });
  route(
    "GET",
    "/api/v1/oauth-clients",
    context => requirePlatformAdmin(context) ?? page(world.oauthClients, context.url)
  );
  route("POST", "/api/v1/oauth-clients", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const body = context.body as unknown as CreateOAuthClientBody;
    if (world.oauthClients.some(entry => entry.clientId === body.clientId)) return problem("OAUTH_CLIENT_EXISTS");
    const bad = ((body.redirectUris as string[] | undefined) ?? []).findIndex(
      uri => !uri.startsWith("https://") && !/^http:\/\/localhost(:\d+)?\//.test(uri)
    );
    if (bad >= 0)
      return problem("VALIDATION_ERROR", {
        issues: [{ path: `/redirectUris/${bad}`, code: "format", message: "https required" }],
      });
    const client = {
      clientId: body.clientId,
      name: body.name,
      type: body.type,
      service: body.service,
      audience: `urn:neotamia:service:${String(body.service)}`,
      redirectUris: body.redirectUris,
      postLogoutRedirectUris: body.postLogoutRedirectUris ?? [],
      scopes: body.scopes,
      skipConsent: body.skipConsent ?? false,
      disabled: false,
      uri: body.uri ?? null,
      icon: body.icon ?? null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    world.oauthClients.push(client);
    return json(
      {
        client,
        clientSecret: body.type === "confidential" ? `ntauth_client_${id().replaceAll("-", "")}` : null,
      },
      201
    );
  });
  route("GET", "/api/v1/oauth-clients/:clientId", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const client = world.oauthClients.find(entry => entry.clientId === context.params.clientId);
    return client ? json(client) : problem("NOT_FOUND");
  });
  route("PATCH", "/api/v1/oauth-clients/:clientId", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const client = world.oauthClients.find(entry => entry.clientId === context.params.clientId);
    if (!client) return problem("NOT_FOUND");
    Object.assign(client, context.body, { updatedAt: new Date() });
    return json(client);
  });
  route("POST", "/api/v1/oauth-clients/:clientId/secret/rotate", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const client = world.oauthClients.find(entry => entry.clientId === context.params.clientId);
    if (!client || client.type !== "confidential") return problem("NOT_FOUND");
    return json({ clientId: client.clientId, clientSecret: `ntauth_client_${id().replaceAll("-", "")}` });
  });

  // --- Organizations, invitations, users, audit (L2) -----------------------------------------
  route("GET", "/api/v1/organizations", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const query = context.url.searchParams.get("query");
    const status = context.url.searchParams.get("status");
    const visible = isPlatformAdmin(context.user)
      ? requirePlatformAdmin(context) === undefined
        ? world.organizations
        : undefined
      : world.organizations.filter(org => {
          const membership = membershipOf(org.id, context.user?.id ?? "");
          return membership?.status === "active" && membership.role !== "member";
        });
    if (!visible) return requirePlatformAdmin(context) as Response;
    return page(
      visible
        .filter(org => (matches(org.name, query) || matches(org.slug, query)) && (!status || org.status === status))
        .map(organizationView),
      context.url
    );
  });
  route("POST", "/api/v1/organizations", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const slug = String(context.body.slug ?? "");
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug))
      return problem("VALIDATION_ERROR", { issues: [{ path: "/slug", code: "pattern", message: "slug" }] });
    if (world.organizations.some(org => org.slug === slug)) return problem("ORGANIZATION_SLUG_TAKEN");
    const org = {
      id: id(),
      name: String(context.body.name),
      slug,
      status: "active" as const,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    world.organizations.push(org);
    return json(organizationView(org), 201);
  });
  route("GET", "/api/v1/organizations/:orgId", context => {
    const denied = requireOrgAdmin(context, context.params.orgId as string);
    if (denied) return denied;
    return json(
      organizationView(
        world.organizations.find(org => org.id === context.params.orgId) as FakeWorld["organizations"][number]
      )
    );
  });
  route("PATCH", "/api/v1/organizations/:orgId", context => {
    const orgId = context.params.orgId as string;
    const denied =
      context.body.status !== undefined ? requirePlatformAdmin(context) : requireOrgAdmin(context, orgId, "owner");
    if (denied) return denied;
    const org = world.organizations.find(entry => entry.id === orgId);
    if (!org) return problem("NOT_FOUND");
    Object.assign(org, context.body, { updatedAt: new Date() });
    return json(organizationView(org));
  });
  route("GET", "/api/v1/organizations/:orgId/members", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const search = context.url.searchParams;
    return page(
      world.memberships
        .filter(entry => entry.organizationId === orgId)
        .map(memberView)
        .filter(
          member =>
            (!search.get("role") || member.role === search.get("role")) &&
            (search.get("status") ? member.status === search.get("status") : member.status !== "removed") &&
            (matches(member.name, search.get("query")) || matches(member.email, search.get("query")))
        ),
      context.url
    );
  });
  route("PATCH", "/api/v1/organizations/:orgId/members/:userId", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    if (context.params.userId === context.user?.id) return problem("SELF_MODIFICATION_FORBIDDEN");
    const entry = membershipOf(orgId, context.params.userId as string);
    if (!entry || entry.status === "removed") return problem("NOT_FOUND");
    const actor = membershipOf(orgId, context.user?.id ?? "");
    const actorIsOwner = actor?.role === "owner" || (!actor && isPlatformAdmin(context.user));
    if (!actorIsOwner && (entry.role === "owner" || context.body.role === "owner")) return problem("FORBIDDEN");
    const losingOwner =
      entry.role === "owner" &&
      ((context.body.role !== undefined && context.body.role !== "owner") || context.body.status === "suspended");
    const owners = world.memberships.filter(
      member => member.organizationId === orgId && member.role === "owner" && member.status === "active"
    );
    if (losingOwner && owners.length <= 1) return problem("LAST_OWNER_REQUIRED");
    Object.assign(entry, context.body, { updatedAt: new Date() });
    record(context, "member.updated", orgId);
    return json(memberView(entry));
  });
  route("DELETE", "/api/v1/organizations/:orgId/members/:userId", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    if (context.params.userId === context.user?.id) return problem("SELF_MODIFICATION_FORBIDDEN");
    const entry = membershipOf(orgId, context.params.userId as string);
    if (!entry) return problem("NOT_FOUND");
    const owners = world.memberships.filter(
      member => member.organizationId === orgId && member.role === "owner" && member.status === "active"
    );
    if (entry.role === "owner" && owners.length <= 1) return problem("LAST_OWNER_REQUIRED");
    entry.status = "removed";
    world.grants = world.grants.map(grant =>
      grant.organizationId === orgId && grant.user.userId === entry.userId
        ? { ...grant, status: "revoked", revokedAt: new Date() }
        : grant
    );
    world.groupMembers = world.groupMembers.filter(
      member =>
        !(
          member.userId === entry.userId &&
          world.groups.some(group => group.id === member.groupId && group.organizationId === orgId)
        )
    );
    return noContent();
  });
  route("GET", "/api/v1/organizations/:orgId/invitations", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const status = context.url.searchParams.get("status");
    return page(
      world.invitations
        .filter(entry => entry.organizationId === orgId && (!status || entry.status === status))
        .map(({ token: _token, ...entry }) => entry),
      context.url
    );
  });
  route("POST", "/api/v1/organizations/:orgId/invitations", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId, context.body.role === "owner" ? "owner" : "admin");
    if (denied) return denied;
    const email = String(context.body.email ?? "").toLowerCase();
    if (!/^\S+@\S+\.\S+$/.test(email))
      return problem("VALIDATION_ERROR", { issues: [{ path: "/email", code: "format", message: "email" }] });
    const existing = world.users.find(user => user.email === email);
    if (existing && membershipOf(orgId, existing.id)?.status === "active") {
      return problem("VALIDATION_ERROR", {
        detail: "already a member",
        issues: [{ path: "/email", code: "member", message: "already a member" }],
      });
    }
    for (const entry of world.invitations) {
      if (entry.organizationId === orgId && entry.email === email && entry.status === "pending")
        entry.status = "cancelled";
    }
    const invitation = {
      id: id(),
      organizationId: orgId,
      email,
      role: context.body.role as Member["role"],
      status: "pending" as const,
      expired: false,
      invitedBy: { userId: context.user?.id ?? "", name: context.user?.name ?? "" },
      expiresAt: new Date(Date.now() + 72 * 3600_000),
      createdAt: new Date(),
    };
    world.invitations.unshift(invitation);
    record(context, "invitation.created", orgId);
    return json(invitation, 201);
  });
  route("DELETE", "/api/v1/invitations/:invitationId", context => {
    const invitation = world.invitations.find(entry => entry.id === context.params.invitationId);
    if (!invitation) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, invitation.organizationId);
    if (denied) return denied;
    invitation.status = "cancelled";
    return noContent();
  });
  route("POST", "/api/v1/invitations/preview", ({ body }) => {
    const invitation = world.invitations.find(
      entry => entry.token === body.token && entry.status === "pending" && !entry.expired
    );
    if (!invitation) return problem("INVITATION_INVALID");
    const org = world.organizations.find(entry => entry.id === invitation.organizationId);
    const [local = "", domain = ""] = invitation.email.split("@");
    return json({
      organizationName: org?.name ?? "",
      role: invitation.role,
      maskedEmail: `${local.slice(0, 1)}***@${domain}`,
      accountExists: world.users.some(user => user.email === invitation.email),
      expiresAt: invitation.expiresAt,
    });
  });
  route("POST", "/api/v1/invitations/accept", context => {
    const invitation = world.invitations.find(
      entry => entry.token === context.body.token && entry.status === "pending" && !entry.expired
    );
    if (!invitation) return problem("INVITATION_INVALID");
    let user = world.users.find(entry => entry.email === invitation.email);
    if (user) {
      if (context.user?.id !== user.id) return problem("FORBIDDEN");
    } else {
      if (String(context.body.password ?? "").length < 12 || !String(context.body.name ?? "").trim()) {
        return problem("VALIDATION_ERROR", { issues: [{ path: "/password", code: "minLength", message: "password" }] });
      }
      user = {
        id: `u-${id().slice(-6)}`,
        email: invitation.email,
        name: String(context.body.name).trim(),
        status: "active",
        platformRoles: [],
        mfaState: "not_enrolled",
        mfaEnrolledAt: null,
        createdAt: new Date(),
      };
      world.users.push(user);
    }
    invitation.status = "accepted";
    world.memberships.push({
      organizationId: invitation.organizationId,
      userId: user.id,
      role: invitation.role,
      status: "active",
      joinedAt: new Date(),
      updatedAt: new Date(),
    });
    record(context, "invitation.accepted", invitation.organizationId);
    return json({ organizationId: invitation.organizationId, next: "/sign-in" });
  });

  const userSummary = (user: FakeUser) => ({
    id: user.id,
    email: user.email,
    name: user.name,
    status: user.status,
    platformRoles: user.platformRoles,
    mfaState: user.mfaState,
    organizationCount: world.memberships.filter(entry => entry.userId === user.id && entry.status !== "removed").length,
    createdAt: user.createdAt,
  });
  const userDetail = (user: FakeUser) => ({
    ...userSummary(user),
    memberships: world.memberships.filter(entry => entry.userId === user.id).map(memberView),
    activeSessionCount: world.sessions.filter(entry => entry.userId === user.id).length,
    statusChangedAt: null,
  });
  route("GET", "/api/v1/users", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const search = context.url.searchParams;
    return page(
      world.users
        .filter(
          user =>
            (matches(user.name, search.get("query")) || matches(user.email, search.get("query"))) &&
            (!search.get("status") || user.status === search.get("status")) &&
            (!search.get("platformRole") || user.platformRoles.includes("platform_admin"))
        )
        .map(userSummary),
      context.url
    );
  });
  route("GET", "/api/v1/users/:userId", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const user = userById(context.params.userId as string);
    return user ? json(userDetail(user)) : problem("NOT_FOUND");
  });
  route("PATCH", "/api/v1/users/:userId/status", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    if (context.params.userId === context.user?.id) return problem("SELF_MODIFICATION_FORBIDDEN");
    const user = userById(context.params.userId as string);
    if (!user) return problem("NOT_FOUND");
    if (user.status === "deleted") return problem("USER_TRANSITION_INVALID");
    user.status = context.body.status as FakeUser["status"];
    if (user.status !== "active") world.sessions = world.sessions.filter(entry => entry.userId !== user.id);
    return json(userDetail(user));
  });
  route("DELETE", "/api/v1/users/:userId", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    if (context.params.userId === context.user?.id) return problem("SELF_MODIFICATION_FORBIDDEN");
    const user = userById(context.params.userId as string);
    if (!user) return problem("NOT_FOUND");
    Object.assign(user, { status: "deleted", email: `deleted+${user.id}@invalid`, name: "" });
    world.sessions = world.sessions.filter(entry => entry.userId !== user.id);
    return noContent();
  });
  route("POST", "/api/v1/users/:userId/sessions/revoke", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    world.sessions = world.sessions.filter(entry => entry.userId !== context.params.userId);
    return noContent();
  });
  route("PUT", "/api/v1/users/:userId/platform-roles/:role", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    const user = userById(context.params.userId as string);
    if (!user) return problem("NOT_FOUND");
    if (!user.platformRoles.includes("platform_admin")) user.platformRoles.push("platform_admin");
    return noContent();
  });
  route("DELETE", "/api/v1/users/:userId/platform-roles/:role", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    if (context.params.userId === context.user?.id) return problem("SELF_MODIFICATION_FORBIDDEN");
    const admins = world.users.filter(
      user => user.platformRoles.includes("platform_admin") && user.status === "active"
    );
    if (admins.length <= 1) return problem("LAST_PLATFORM_ADMIN_REQUIRED");
    const user = userById(context.params.userId as string);
    if (!user) return problem("NOT_FOUND");
    user.platformRoles = [];
    return noContent();
  });

  function auditScopes(context: Context) {
    const platform = isPlatformAdmin(context.user) && elevated(context.session);
    const organizations = platform
      ? world.organizations
      : world.organizations.filter(org => {
          const membership = membershipOf(org.id, context.user?.id ?? "");
          return membership?.status === "active" && membership.role !== "member";
        });
    const services = world.services
      .filter(service => platform || service.owner.userId === context.user?.id)
      .map(service => service.key);
    return { platform, organizations: organizations.map(org => ({ id: org.id, name: org.name })), services };
  }
  function auditEvents(context: Context): AuditEvent[] | Response {
    const scopes = auditScopes(context);
    if (!scopes.platform && scopes.organizations.length === 0 && scopes.services.length === 0)
      return problem("FORBIDDEN");
    const search = context.url.searchParams;
    const orgIds = new Set(scopes.organizations.map(org => org.id));
    const organizationId = search.get("organizationId");
    if (organizationId && !scopes.platform && !orgIds.has(organizationId)) return problem("NOT_FOUND");
    const action = search.get("action");
    const from = search.get("from") ? Date.parse(search.get("from") as string) : undefined;
    const to = search.get("to") ? Date.parse(search.get("to") as string) : undefined;
    return world.audit.filter(
      event =>
        (scopes.platform ||
          (event.organizationId && orgIds.has(event.organizationId)) ||
          (event.service && scopes.services.includes(event.service))) &&
        (!organizationId || event.organizationId === organizationId) &&
        (!search.get("service") || event.service === search.get("service")) &&
        (!search.get("actorUserId") || event.actor.userId === search.get("actorUserId")) &&
        (!search.get("outcome") || event.outcome === search.get("outcome")) &&
        (!action ||
          (action.endsWith("*") ? event.action.startsWith(action.slice(0, -1)) : event.action.startsWith(action))) &&
        (from === undefined || event.createdAt.getTime() >= from) &&
        (to === undefined || event.createdAt.getTime() <= to)
    );
  }
  route("GET", "/api/v1/audit-events/scopes", context => requireSession(context) ?? json(auditScopes(context)));
  route("GET", "/api/v1/audit-events", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const events = auditEvents(context);
    return events instanceof Response ? events : page(events, context.url);
  });
  route("GET", "/api/v1/audit-events/export", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const events = auditEvents(context);
    if (events instanceof Response) return events;
    return new Response(events.map(event => JSON.stringify(event)).join("\n") + "\n", {
      headers: { "content-type": "application/x-ndjson", "x-ntauth-export-truncated": "false" },
    });
  });

  // --- IAM (L3) ------------------------------------------------------------------------------
  route("GET", "/api/v1/services", context => requireSession(context) ?? page(world.services, context.url));
  route("POST", "/api/v1/services", context => {
    const denied = requirePlatformAdmin(context);
    if (denied) return denied;
    if (world.services.some(service => service.key === context.body.key)) return problem("SERVICE_KEY_TAKEN");
    const owner = userById(String(context.body.ownerUserId));
    if (!owner)
      return problem("VALIDATION_ERROR", { issues: [{ path: "/ownerUserId", code: "format", message: "owner" }] });
    const service = {
      key: String(context.body.key),
      name: String(context.body.name),
      status: "active" as const,
      owner: { userId: owner.id, name: owner.name },
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    world.services.push(service);
    return json(service, 201);
  });
  function requireServiceOwner(context: Context, key: string): Response | undefined {
    const missing = requireSession(context);
    if (missing) return missing;
    const service = world.services.find(entry => entry.key === key);
    if (!service) return problem("NOT_FOUND");
    if (service.owner.userId === context.user?.id) return undefined;
    return isPlatformAdmin(context.user) ? requirePlatformAdmin(context) : problem("FORBIDDEN");
  }
  route("GET", "/api/v1/services/:serviceKey", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const service = world.services.find(entry => entry.key === context.params.serviceKey);
    return service ? json(service) : problem("NOT_FOUND");
  });
  route("PATCH", "/api/v1/services/:serviceKey", context => {
    const key = context.params.serviceKey as string;
    const denied =
      context.body.ownerUserId !== undefined || context.body.status !== undefined
        ? requirePlatformAdmin(context)
        : requireServiceOwner(context, key);
    if (denied) return denied;
    const service = world.services.find(entry => entry.key === key);
    if (!service) return problem("NOT_FOUND");
    if (typeof context.body.name === "string") service.name = context.body.name;
    if (context.body.status === "active" || context.body.status === "inactive") service.status = context.body.status;
    if (typeof context.body.ownerUserId === "string") {
      const owner = userById(context.body.ownerUserId);
      if (!owner)
        return problem("VALIDATION_ERROR", { issues: [{ path: "/ownerUserId", code: "format", message: "owner" }] });
      service.owner = { userId: owner.id, name: owner.name };
    }
    service.updatedAt = new Date();
    return json(service);
  });
  route("GET", "/api/v1/services/:serviceKey/catalog", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const search = context.url.searchParams;
    return page(
      world.catalog.filter(
        entry =>
          entry.service === context.params.serviceKey &&
          (!search.get("kind") || entry.kind === search.get("kind")) &&
          (!search.get("status") || entry.status === search.get("status"))
      ),
      context.url
    );
  });
  route("POST", "/api/v1/services/:serviceKey/catalog", context => {
    const key = context.params.serviceKey as string;
    const denied = requireServiceOwner(context, key);
    if (denied) return denied;
    const identifier = String(context.body.identifier ?? "");
    const kind: CatalogEntry["kind"] = context.body.kind === "resource" ? "resource" : "action";
    if (!identifier.startsWith(`${key}:`))
      return problem("VALIDATION_ERROR", { issues: [{ path: "/identifier", code: "scope", message: "service" }] });
    if (world.catalog.some(entry => entry.identifier === identifier && entry.kind === kind))
      return problem("CATALOG_ENTRY_EXISTS");
    const entry = {
      id: id(),
      service: key,
      kind,
      identifier,
      description: typeof context.body.description === "string" ? context.body.description : null,
      status: "active" as const,
      createdAt: new Date(),
    };
    world.catalog.push(entry);
    return json(entry, 201);
  });
  route("PATCH", "/api/v1/catalog-entries/:entryId", context => {
    const entry = world.catalog.find(candidate => candidate.id === context.params.entryId);
    if (!entry) return problem("NOT_FOUND");
    const denied = requireServiceOwner(context, entry.service);
    if (denied) return denied;
    Object.assign(entry, context.body);
    return json(entry);
  });

  route("GET", "/api/v1/organizations/:orgId/service-grants", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const search = context.url.searchParams;
    return page(
      world.grants.filter(
        grant =>
          grant.organizationId === orgId &&
          (!search.get("service") || grant.service === search.get("service")) &&
          (!search.get("status") || grant.status === search.get("status")) &&
          (!search.get("userId") || grant.user.userId === search.get("userId"))
      ),
      context.url
    );
  });
  route("POST", "/api/v1/organizations/:orgId/service-grants", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const user = userById(String(context.body.userId));
    if (!user || membershipOf(orgId, user.id)?.status !== "active") return problem("PRINCIPAL_INVALID");
    if (
      world.grants.some(
        grant =>
          grant.organizationId === orgId &&
          grant.user.userId === user.id &&
          grant.service === context.body.service &&
          grant.status !== "revoked"
      )
    ) {
      return problem("SERVICE_GRANT_EXISTS");
    }
    const grant = {
      id: id(),
      organizationId: orgId,
      service: String(context.body.service),
      user: { userId: user.id, name: user.name, email: user.email },
      status: "active" as const,
      createdBy: context.user?.id ?? "",
      createdAt: new Date(),
      revokedAt: null,
    };
    world.grants.unshift(grant);
    record(context, "service_grant.created", orgId);
    return json(grant, 201);
  });
  route("PATCH", "/api/v1/service-grants/:grantId", context => {
    const grant = world.grants.find(entry => entry.id === context.params.grantId);
    if (!grant) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, grant.organizationId);
    if (denied) return denied;
    if (grant.status === "revoked") return problem("NOT_FOUND");
    grant.status = context.body.status === "inactive" ? "inactive" : "active";
    return json(grant);
  });
  route("DELETE", "/api/v1/service-grants/:grantId", context => {
    const grant = world.grants.find(entry => entry.id === context.params.grantId);
    if (!grant) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, grant.organizationId);
    if (denied) return denied;
    grant.status = "revoked";
    grant.revokedAt = new Date();
    record(context, "service_grant.revoked", grant.organizationId);
    return noContent();
  });

  route("GET", "/api/v1/organizations/:orgId/groups", context => {
    const orgId = context.params.orgId as string;
    return (
      requireOrgAdmin(context, orgId) ??
      page(world.groups.filter(group => group.organizationId === orgId).map(groupView), context.url)
    );
  });
  route("POST", "/api/v1/organizations/:orgId/groups", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const name = String(context.body.name ?? "").trim();
    if (world.groups.some(group => group.organizationId === orgId && group.name.toLowerCase() === name.toLowerCase()))
      return problem("GROUP_NAME_TAKEN");
    const group = { id: id(), organizationId: orgId, name, createdAt: new Date(), updatedAt: new Date() };
    world.groups.push(group);
    return json(groupView(group), 201);
  });
  const groupOf = (groupId: string) => world.groups.find(group => group.id === groupId);
  route("GET", "/api/v1/groups/:groupId", context => {
    const group = groupOf(context.params.groupId as string);
    if (!group) return requireSession(context) ?? problem("NOT_FOUND");
    return requireOrgAdmin(context, group.organizationId) ?? json(groupView(group));
  });
  route("PATCH", "/api/v1/groups/:groupId", context => {
    const group = groupOf(context.params.groupId as string);
    if (!group) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, group.organizationId);
    if (denied) return denied;
    const name = String(context.body.name ?? "").trim();
    if (
      world.groups.some(
        other =>
          other.id !== group.id &&
          other.organizationId === group.organizationId &&
          other.name.toLowerCase() === name.toLowerCase()
      )
    ) {
      return problem("GROUP_NAME_TAKEN");
    }
    group.name = name;
    group.updatedAt = new Date();
    return json(groupView(group));
  });
  route("DELETE", "/api/v1/groups/:groupId", context => {
    const group = groupOf(context.params.groupId as string);
    if (!group) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, group.organizationId);
    if (denied) return denied;
    if (world.attachments.some(entry => entry.principal.type === "group" && entry.principal.groupId === group.id)) {
      return problem("VALIDATION_ERROR", {
        detail: "group has attachments",
        issues: [{ path: "/groupId", code: "attached", message: "attached" }],
      });
    }
    world.groups = world.groups.filter(entry => entry !== group);
    return noContent();
  });
  route("GET", "/api/v1/groups/:groupId/members", context => {
    const group = groupOf(context.params.groupId as string);
    if (!group) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, group.organizationId);
    if (denied) return denied;
    return page(
      world.groupMembers
        .filter(entry => entry.groupId === group.id)
        .map(entry => userById(entry.userId) as FakeUser)
        .map(user => ({ userId: user.id, email: user.email, name: user.name })),
      context.url
    );
  });
  route("PUT", "/api/v1/groups/:groupId/members/:userId", context => {
    const group = groupOf(context.params.groupId as string);
    if (!group) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, group.organizationId);
    if (denied) return denied;
    if (membershipOf(group.organizationId, context.params.userId as string)?.status !== "active")
      return problem("PRINCIPAL_INVALID");
    if (!world.groupMembers.some(entry => entry.groupId === group.id && entry.userId === context.params.userId)) {
      world.groupMembers.push({ groupId: group.id, userId: context.params.userId as string });
    }
    return noContent();
  });
  route("DELETE", "/api/v1/groups/:groupId/members/:userId", context => {
    const group = groupOf(context.params.groupId as string);
    if (!group) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, group.organizationId);
    if (denied) return denied;
    world.groupMembers = world.groupMembers.filter(
      entry => !(entry.groupId === group.id && entry.userId === context.params.userId)
    );
    return noContent();
  });

  const policyOf = (policyId: string) => world.policies.find(policy => policy.id === policyId);
  function catalogContext(service: string) {
    const active = world.catalog.filter(entry => entry.service === service && entry.status === "active");
    return {
      expectedService: service,
      actions: new Set(active.filter(entry => entry.kind === "action").map(entry => entry.identifier)),
      resources: new Set(active.filter(entry => entry.kind === "resource").map(entry => entry.identifier)),
    };
  }
  function invalidPolicy(service: string, document: unknown): Response | undefined {
    const result = validatePolicyDocument(document, catalogContext(service));
    if (result.ok) return undefined;
    return problem("POLICY_INVALID", {
      issues: result.issues.map(({ path, code, message }) => ({ path, code, message })),
    });
  }
  route("GET", "/api/v1/organizations/:orgId/policies", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const search = context.url.searchParams;
    return page(
      world.policies
        .filter(
          policy =>
            policy.organizationId === orgId &&
            (!search.get("service") || policy.service === search.get("service")) &&
            (!search.get("status") || policy.status === search.get("status"))
        )
        .map(policyView),
      context.url
    );
  });
  route("POST", "/api/v1/organizations/:orgId/policies", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const service = String(context.body.service ?? "");
    const invalid = invalidPolicy(service, context.body.document);
    if (invalid) return invalid;
    if (
      world.policies.some(
        policy => policy.organizationId === orgId && policy.service === service && policy.name === context.body.name
      )
    ) {
      return problem("POLICY_NAME_TAKEN");
    }
    const policy = {
      id: id(),
      organizationId: orgId,
      service,
      name: String(context.body.name),
      status: "active" as const,
      currentVersion: 1,
      document: context.body.document as FakeWorld["policies"][number]["document"],
      documentHash: "a".repeat(64),
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    world.policies.push(policy);
    world.versions.push({
      policyId: policy.id,
      version: 1,
      document: policy.document,
      documentHash: policy.documentHash,
      sourceVersion: null,
      createdBy: { userId: context.user?.id ?? "", name: context.user?.name ?? "" },
      createdAt: new Date(),
    });
    record(context, "iam.policy.created", orgId);
    return json(policyView(policy), 201);
  });
  route("POST", "/api/v1/policies/validate", context => {
    const missing = requireSession(context);
    if (missing) return missing;
    const result = validatePolicyDocument(context.body.document, catalogContext(String(context.body.service ?? "")));
    return json({
      valid: result.ok,
      issues: result.ok ? [] : result.issues.map(({ path, code, message }) => ({ path, code, message })),
    });
  });
  route("GET", "/api/v1/policies/:policyId", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    return requireOrgAdmin(context, policy.organizationId) ?? json(policyView(policy));
  });
  route("PATCH", "/api/v1/policies/:policyId", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, policy.organizationId);
    if (denied) return denied;
    Object.assign(policy, context.body, { updatedAt: new Date() });
    return json(policyView(policy));
  });
  route("GET", "/api/v1/policies/:policyId/versions", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    return (
      requireOrgAdmin(context, policy.organizationId) ??
      page(
        world.versions
          .filter(entry => entry.policyId === policy.id)
          .toSorted((a, b) => b.version - a.version)
          .map(({ policyId: _policyId, ...entry }) => entry),
        context.url
      )
    );
  });
  route("GET", "/api/v1/policies/:policyId/versions/:version", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, policy.organizationId);
    if (denied) return denied;
    const version = world.versions.find(
      entry => entry.policyId === policy.id && entry.version === Number(context.params.version)
    );
    if (!version) return problem("NOT_FOUND");
    const { policyId: _policyId, ...rest } = version;
    return json(rest);
  });
  function newVersion(
    context: Context,
    policy: FakeWorld["policies"][number],
    document: FakeWorld["policies"][number]["document"],
    sourceVersion: number | null
  ) {
    policy.currentVersion += 1;
    policy.document = document;
    policy.updatedAt = new Date();
    world.versions.push({
      policyId: policy.id,
      version: policy.currentVersion,
      document,
      documentHash: "b".repeat(64),
      sourceVersion,
      createdBy: { userId: context.user?.id ?? "", name: context.user?.name ?? "" },
      createdAt: new Date(),
    });
    return json(policyView(policy), 201);
  }
  route("POST", "/api/v1/policies/:policyId/versions", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, policy.organizationId);
    if (denied) return denied;
    if (context.body.expectedVersion !== policy.currentVersion) return problem("POLICY_VERSION_CONFLICT");
    const invalid = invalidPolicy(policy.service, context.body.document);
    if (invalid) return invalid;
    return newVersion(context, policy, context.body.document as FakeWorld["policies"][number]["document"], null);
  });
  route("POST", "/api/v1/policies/:policyId/rollback", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, policy.organizationId);
    if (denied) return denied;
    if (context.body.expectedVersion !== policy.currentVersion) return problem("POLICY_VERSION_CONFLICT");
    const target = world.versions.find(
      entry => entry.policyId === policy.id && entry.version === context.body.targetVersion
    );
    if (!target) return problem("NOT_FOUND");
    return newVersion(context, policy, target.document, target.version);
  });
  route("GET", "/api/v1/policies/:policyId/attachments", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    return (
      requireOrgAdmin(context, policy.organizationId) ??
      page(
        world.attachments.filter(entry => entry.policyId === policy.id),
        context.url
      )
    );
  });
  route("POST", "/api/v1/policies/:policyId/attachments", context => {
    const policy = policyOf(context.params.policyId as string);
    if (!policy) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, policy.organizationId);
    if (denied) return denied;
    const principal = context.body.principal as FakeWorld["attachments"][number]["principal"];
    const same = (other: typeof principal) => JSON.stringify(other) === JSON.stringify(principal);
    if (world.attachments.some(entry => entry.policyId === policy.id && same(entry.principal)))
      return problem("ATTACHMENT_EXISTS");
    let label: string;
    if (principal.type === "user") {
      const user = userById(principal.userId);
      if (!user || membershipOf(policy.organizationId, user.id)?.status !== "active")
        return problem("PRINCIPAL_INVALID");
      label = `Utilisateur : ${user.name}`;
    } else if (principal.type === "group") {
      const group = groupOf(principal.groupId);
      if (!group || group.organizationId !== policy.organizationId) return problem("PRINCIPAL_INVALID");
      label = `Groupe : ${group.name}`;
    } else {
      label = `Rôle : ${principal.role}`;
    }
    const attachment = {
      id: id(),
      policyId: policy.id,
      principal,
      principalLabel: label,
      createdBy: context.user?.id ?? "",
      createdAt: new Date(),
    };
    world.attachments.push(attachment);
    record(context, "iam.policy.attached", policy.organizationId);
    return json(attachment, 201);
  });
  route("DELETE", "/api/v1/attachments/:attachmentId", context => {
    const attachment = world.attachments.find(entry => entry.id === context.params.attachmentId);
    if (!attachment) return problem("NOT_FOUND");
    const denied = requireOrgAdmin(context, policyOf(attachment.policyId)?.organizationId ?? "");
    if (denied) return denied;
    world.attachments = world.attachments.filter(entry => entry !== attachment);
    return noContent();
  });
  route("GET", "/api/v1/organizations/:orgId/members/:userId/effective-policies", context => {
    const orgId = context.params.orgId as string;
    const denied = requireOrgAdmin(context, orgId);
    if (denied) return denied;
    const userId = context.params.userId as string;
    const service = context.url.searchParams.get("service") ?? "";
    const membership = membershipOf(orgId, userId);
    const user = userById(userId);
    const org = world.organizations.find(entry => entry.id === orgId);
    if (!membership || !user || !org) return problem("NOT_FOUND");
    const granted =
      membership.status === "active" &&
      world.grants.some(
        grant =>
          grant.organizationId === orgId &&
          grant.user.userId === userId &&
          grant.service === service &&
          grant.status === "active"
      );
    const groupIds = new Set(world.groupMembers.filter(entry => entry.userId === userId).map(entry => entry.groupId));
    const policies = granted
      ? world.policies
          .filter(policy => policy.organizationId === orgId && policy.service === service && policy.status === "active")
          .filter(policy =>
            world.attachments.some(
              entry =>
                entry.policyId === policy.id &&
                ((entry.principal.type === "user" && entry.principal.userId === userId) ||
                  (entry.principal.type === "role" && entry.principal.role === membership.role) ||
                  (entry.principal.type === "group" && groupIds.has(entry.principal.groupId)))
            )
          )
      : [];
    return json({
      etag: `"${"c".repeat(64)}"`,
      organizationId: orgId,
      service,
      subjectUserId: userId,
      policies: policies.map(policy => ({
        id: policy.id,
        name: policy.name,
        version: policy.currentVersion,
        documentHash: policy.documentHash,
        statements: policy.document.statements,
      })),
      statements: policies.flatMap(policy => policy.document.statements),
      conditionContext: {
        user: { id: user.id, name: user.name, email: user.email, email_verified: true },
        organization: { id: org.id, slug: org.slug, role: membership.role },
        service: { key: service },
      },
    });
  });

  // --- Test controls -------------------------------------------------------------------------
  route("POST", "/__fake/reset", ({ body }) => {
    world = createWorld((body.scenario as Scenario | undefined) ?? "default");
    failures = [];
    autoSessionUserId = typeof body.autoSessionUserId === "string" ? body.autoSessionUserId : options.autoSessionUserId;
    return json({ ok: true });
  });
  route("POST", "/__fake/elevate", ({ body }) => {
    for (const session of world.sessions) {
      if (session.userId === body.userId) session.elevatedUntil = new Date(Date.now() + 10 * 60_000);
    }
    return json({ ok: true });
  });
  route("POST", "/__fake/fail", ({ body }) => {
    failures.push({
      method: String(body.method ?? "GET"),
      path: String(body.path ?? ""),
      status: Number(body.status ?? 500),
      ...(typeof body.code === "string" ? { code: body.code as ProblemCode } : {}),
      ...(typeof body.retryAfterSeconds === "number" ? { retryAfterSeconds: body.retryAfterSeconds } : {}),
      times: Number(body.times ?? 1),
    });
    return json({ ok: true });
  });
  route("GET", "/rp/callback", ({ url }) => {
    const rows = [...url.searchParams]
      .map(([key, value]) => `<tr><th>${key}</th><td>${value.replace(/[<>&"]/g, "")}</td></tr>`)
      .join("");
    return new Response(
      `<!doctype html><html lang="fr"><head><title>NTScout (RP de test)</title></head><body><h1>Retour vers NTScout</h1><table>${rows}</table></body></html>`,
      {
        headers: { "content-type": "text/html; charset=utf-8" },
      }
    );
  });

  function autoSession(userId: string): FakeSession {
    let session = world.sessions.find(entry => entry.userId === userId && entry.token.startsWith("auto_"));
    if (!session) {
      session = {
        id: id(),
        token: `auto_${userId}`,
        userId,
        userAgent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
        createdAt: new Date(Date.now() - 3600_000),
        updatedAt: new Date(),
        expiresAt: new Date(Date.now() + 7 * 24 * 3600_000),
        elevatedUntil: null,
      };
      world.sessions.push(session);
    }
    return session;
  }

  function sessionOf(request: Request): FakeSession | undefined {
    const cookie = request.headers.get("cookie") ?? "";
    const token = /(?:^|;\s*)fake\.session=([^;]+)/.exec(cookie)?.[1];
    if (token) return world.sessions.find(entry => entry.token === token);
    return autoSessionUserId ? autoSession(autoSessionUserId) : undefined;
  }

  async function handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const failure = failures.find(
      entry => entry.method === request.method && entry.path === url.pathname && entry.times > 0
    );
    if (failure) {
      failure.times -= 1;
      if (failure.code) {
        return problem(
          failure.code,
          failure.retryAfterSeconds ? { retryAfterSeconds: failure.retryAfterSeconds } : {},
          failure.retryAfterSeconds ? { "retry-after": String(failure.retryAfterSeconds) } : {}
        );
      }
      return Response.json(
        {
          code: "INTERNAL_ERROR",
          status: failure.status,
          requestId: id(),
          title: "Internal server error",
          type: "internal-error",
        },
        { status: failure.status, headers: { "x-request-id": id() } }
      );
    }
    for (const entry of routes) {
      if (entry.method !== request.method) continue;
      const match = entry.pattern.exec(url.pathname);
      if (!match) continue;
      const params = Object.fromEntries(
        entry.keys.map((key, index) => [key, decodeURIComponent(match[index + 1] ?? "")])
      );
      let body: Record<string, unknown> = {};
      if (request.method !== "GET" && request.method !== "HEAD") {
        const text = await request.text();
        try {
          body = text ? (JSON.parse(text) as Record<string, unknown>) : {};
        } catch {
          return problem("PARSE_ERROR");
        }
      }
      const session = sessionOf(request);
      const user = session ? userById(session.userId) : undefined;
      return entry.handler({ request, url, params, body, session, user });
    }
    return url.pathname.startsWith("/api/auth/") ? json({ code: "NOT_FOUND" }, 404) : problem("NOT_FOUND");
  }

  return {
    handle,
    get world() {
      return world;
    },
    reset(scenario: Scenario = "default") {
      world = createWorld(scenario);
      failures = [];
    },
    fail(entry: Omit<Failure, "times"> & { times?: number }) {
      failures.push({ times: 1, ...entry });
    },
    /** Elevates every session of a user (tests that start in admin mode). */
    elevate(userId: string) {
      if (autoSessionUserId === userId) autoSession(userId);
      for (const session of world.sessions)
        if (session.userId === userId) session.elevatedUntil = new Date(Date.now() + 10 * 60_000);
    },
    /** Adds a second session so the session list has something to revoke. */
    addSession(userId: string, userAgent: string) {
      world.sessions.push({
        id: id(),
        token: `other_${id()}`,
        userId,
        userAgent,
        createdAt: new Date(Date.now() - 86_400_000),
        updatedAt: new Date(Date.now() - 7_200_000),
        expiresAt: new Date(Date.now() + 86_400_000),
        elevatedUntil: null,
      });
    },
    signInAs(userId: string | undefined) {
      autoSessionUserId = userId;
    },
  };
}

export type FakeApi = ReturnType<typeof createFakeApi>;
