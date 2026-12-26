// Fixture world of the in-memory API adapter, typed by the contracts. Dates are relative to the
// moment of the reset so relative labels ("il y a 2 heures") stay stable across runs.
import type {
  AuditEvent,
  CatalogEntry,
  EmailJob,
  Group,
  Invitation,
  MembershipStatus,
  MfaState,
  OAuthClient,
  Organization,
  OrganizationRole,
  Policy,
  PolicyVersion,
  Service,
  ServiceGrant,
  SigningKey,
  UserStatus,
} from "@neotamia/ntauth-contracts";
import type { Attachment } from "../../app/lib/api/contract";

export const FAKE_PASSWORD = "Correct-Horse-Battery-42";
export const FAKE_TOTP = "123456";
export const FAKE_SIGNATURE = "fake-signature-0123456789abcdef";
export const RP_REDIRECT_URI = "http://127.0.0.1:58280/rp/callback";
export const VALID_RESET_TOKEN = "reset_token_valid_0123456789abcdefghij";
export const INVITE_NEW_TOKEN = "invite_token_new_account_0123456789abc";
export const INVITE_EXISTING_TOKEN = "invite_token_existing_acct_0123456789";

export type Scenario = "default" | "single-org" | "no-org" | "consented";

export interface FakeUser {
  id: string;
  email: string;
  name: string;
  status: UserStatus;
  platformRoles: "platform_admin"[];
  mfaState: MfaState;
  mfaEnrolledAt: Date | null;
  createdAt: Date;
}

export interface FakeMembership {
  organizationId: string;
  userId: string;
  role: OrganizationRole;
  status: MembershipStatus;
  joinedAt: Date;
  updatedAt: Date;
}

export interface FakeSession {
  id: string;
  token: string;
  userId: string;
  userAgent: string;
  createdAt: Date;
  updatedAt: Date;
  expiresAt: Date;
  elevatedUntil: Date | null;
}

export interface FakeWorld {
  now: number;
  users: FakeUser[];
  organizations: Omit<Organization, "memberCount">[];
  memberships: FakeMembership[];
  invitations: (Invitation & { token?: string })[];
  sessions: FakeSession[];
  services: Service[];
  catalog: CatalogEntry[];
  grants: ServiceGrant[];
  groups: Omit<Group, "memberCount">[];
  groupMembers: { groupId: string; userId: string }[];
  policies: Omit<Policy, "attachmentCount">[];
  versions: (PolicyVersion & { policyId: string })[];
  attachments: Attachment[];
  oauthClients: OAuthClient[];
  consents: { userId: string; clientId: string; organizationId: string }[];
  selections: { userId: string; queryKey: string; organizationId: string }[];
  signingKeys: SigningKey[];
  emailJobs: EmailJob[];
  audit: AuditEvent[];
  resetTokens: string[];
}

export const IDS = {
  acme: "0b6f1c1e-5a7d-4c1a-9a51-1f3a6d6f0a01",
  globex: "0b6f1c1e-5a7d-4c1a-9a51-1f3a6d6f0a02",
  initech: "0b6f1c1e-5a7d-4c1a-9a51-1f3a6d6f0a03",
  analysts: "4a1c7e52-2d0b-4f8e-8b8b-5c2e7d9a1b01",
  readPolicy: "7d2e9f10-3b4c-4d5e-8f60-718293a4b501",
  denyArchived: "7d2e9f10-3b4c-4d5e-8f60-718293a4b502",
} as const;

const minutes = (n: number) => n * 60_000;
const days = (n: number) => n * 24 * 3600_000;
const uuid = (n: number) => `9f0c2b7a-1d3e-4f5a-8b6c-${String(n).padStart(12, "0")}`;

export function createWorld(scenario: Scenario = "default"): FakeWorld {
  const now = Date.now();
  const at = (offset: number) => new Date(now - offset);

  const users: FakeUser[] = [
    {
      id: "u-camille",
      email: "camille.martin@neotamia.test",
      name: "Camille Martin",
      status: "active",
      platformRoles: ["platform_admin"],
      mfaState: "verified",
      mfaEnrolledAt: at(days(120)),
      createdAt: at(days(200)),
    },
    {
      id: "u-alice",
      email: "alice@acme.test",
      name: "Alice Durand",
      status: "active",
      platformRoles: [],
      mfaState: "not_enrolled",
      mfaEnrolledAt: null,
      createdAt: at(days(40)),
    },
    {
      id: "u-olivia",
      email: "olivia.bernard@acme.test",
      name: "Olivia Bernard",
      status: "active",
      platformRoles: [],
      mfaState: "verified",
      mfaEnrolledAt: at(days(60)),
      createdAt: at(days(90)),
    },
    {
      id: "u-bob",
      email: "bob.lefevre@acme.test",
      name: "Bob Lefèvre",
      status: "active",
      platformRoles: [],
      mfaState: "not_enrolled",
      mfaEnrolledAt: null,
      createdAt: at(days(80)),
    },
    {
      id: "u-zoe",
      email: "zoe.petit@acme.test",
      name: "Zoé Petit",
      status: "suspended",
      platformRoles: [],
      mfaState: "not_enrolled",
      mfaEnrolledAt: null,
      createdAt: at(days(30)),
    },
    {
      id: "u-noah",
      email: "noah.garcia@globex.test",
      name: "Noah Garcia",
      status: "active",
      platformRoles: [],
      mfaState: "not_enrolled",
      mfaEnrolledAt: null,
      createdAt: at(days(25)),
    },
    {
      id: "u-pending",
      email: "new.admin@neotamia.test",
      name: "Sasha Moreau",
      status: "active",
      platformRoles: ["platform_admin"],
      mfaState: "not_enrolled",
      mfaEnrolledAt: null,
      createdAt: at(days(2)),
    },
  ];

  const organizations: FakeWorld["organizations"] = [
    { id: IDS.acme, name: "Acme", slug: "acme", status: "active", createdAt: at(days(150)), updatedAt: at(days(3)) },
    {
      id: IDS.globex,
      name: "Globex",
      slug: "globex",
      status: "active",
      createdAt: at(days(100)),
      updatedAt: at(days(10)),
    },
    {
      id: IDS.initech,
      name: "Initech",
      slug: "initech",
      status: "suspended",
      createdAt: at(days(300)),
      updatedAt: at(days(20)),
    },
  ];

  const membership = (
    organizationId: string,
    userId: string,
    role: OrganizationRole,
    status: MembershipStatus = "active"
  ): FakeMembership => ({
    organizationId,
    userId,
    role,
    status,
    joinedAt: at(days(30)),
    updatedAt: at(days(5)),
  });
  const memberships: FakeMembership[] = [
    membership(IDS.acme, "u-olivia", "owner"),
    membership(IDS.acme, "u-bob", "admin"),
    membership(IDS.acme, "u-alice", "member"),
    membership(IDS.acme, "u-zoe", "member", "suspended"),
    membership(IDS.globex, "u-alice", "member"),
    membership(IDS.globex, "u-noah", "owner"),
    membership(IDS.initech, "u-alice", "member"),
  ];

  const services: Service[] = [
    {
      key: "ntscout",
      name: "NTScout",
      status: "active",
      owner: { userId: "u-olivia", name: "Olivia Bernard" },
      createdAt: at(days(140)),
      updatedAt: at(days(7)),
    },
    {
      key: "billing",
      name: "Facturation",
      status: "inactive",
      owner: { userId: "u-camille", name: "Camille Martin" },
      createdAt: at(days(50)),
      updatedAt: at(days(50)),
    },
  ];

  const entry = (n: number, kind: CatalogEntry["kind"], identifier: string, description: string): CatalogEntry => ({
    id: uuid(100 + n),
    service: "ntscout",
    kind,
    identifier,
    description,
    status: "active",
    createdAt: at(days(100 - n)),
  });
  const catalog: CatalogEntry[] = [
    entry(1, "action", "ntscout:report:read", "Lire un rapport"),
    entry(2, "action", "ntscout:report:write", "Créer ou modifier un rapport"),
    entry(3, "action", "ntscout:report:delete", "Supprimer un rapport"),
    entry(4, "resource", "ntscout:report:*", "Tous les rapports"),
    entry(5, "resource", "ntscout:report:archived", "Rapports archivés"),
  ];

  const grant = (n: number, organizationId: string, userId: string, status: ServiceGrant["status"]): ServiceGrant => {
    const user = users.find(candidate => candidate.id === userId) as FakeUser;
    return {
      id: uuid(200 + n),
      organizationId,
      service: "ntscout",
      user: { userId, name: user.name, email: user.email },
      status,
      createdBy: "u-olivia",
      createdAt: at(days(20 - n)),
      revokedAt: status === "revoked" ? at(days(1)) : null,
    };
  };
  const grants: ServiceGrant[] = [grant(2, IDS.acme, "u-bob", "inactive"), grant(3, IDS.acme, "u-olivia", "active")];
  if (scenario !== "no-org") grants.push(grant(1, IDS.acme, "u-alice", "active"));
  if (scenario === "default" || scenario === "consented") grants.push(grant(4, IDS.globex, "u-alice", "active"));

  const readDocument = {
    version: "2026-01-01" as const,
    statements: [
      {
        sid: "ReadReports",
        effect: "Allow" as const,
        actions: ["ntscout:report:read"],
        resources: ["ntscout:report:*"],
      },
    ],
  };
  const denyDocument = {
    version: "2026-01-01" as const,
    statements: [{ effect: "Deny" as const, actions: ["ntscout:report:*"], resources: ["ntscout:report:archived"] }],
  };
  const hash = (n: number) => String(n).repeat(64).slice(0, 64);
  const policies: FakeWorld["policies"] = [
    {
      id: IDS.readPolicy,
      organizationId: IDS.acme,
      service: "ntscout",
      name: "Lecture des rapports",
      status: "active",
      currentVersion: 2,
      document: readDocument,
      documentHash: hash(2),
      createdAt: at(days(15)),
      updatedAt: at(days(2)),
    },
    {
      id: IDS.denyArchived,
      organizationId: IDS.acme,
      service: "ntscout",
      name: "Archives interdites",
      status: "inactive",
      currentVersion: 1,
      document: denyDocument,
      documentHash: hash(3),
      createdAt: at(days(9)),
      updatedAt: at(days(9)),
    },
  ];
  const versions: FakeWorld["versions"] = [
    {
      policyId: IDS.readPolicy,
      version: 1,
      document: {
        version: "2026-01-01",
        statements: [{ effect: "Allow", actions: ["ntscout:report:read"], resources: ["ntscout:report:archived"] }],
      },
      documentHash: hash(1),
      sourceVersion: null,
      createdBy: { userId: "u-olivia", name: "Olivia Bernard" },
      createdAt: at(days(15)),
    },
    {
      policyId: IDS.readPolicy,
      version: 2,
      document: readDocument,
      documentHash: hash(2),
      sourceVersion: null,
      createdBy: { userId: "u-bob", name: "Bob Lefèvre" },
      createdAt: at(days(2)),
    },
    {
      policyId: IDS.denyArchived,
      version: 1,
      document: denyDocument,
      documentHash: hash(3),
      sourceVersion: null,
      createdBy: { userId: "u-olivia", name: "Olivia Bernard" },
      createdAt: at(days(9)),
    },
  ];
  const attachments: Attachment[] = [
    {
      id: uuid(300),
      policyId: IDS.readPolicy,
      principal: { type: "role", role: "member" },
      principalLabel: "Rôle : membre",
      createdBy: "u-olivia",
      createdAt: at(days(14)),
    },
    {
      id: uuid(301),
      policyId: IDS.readPolicy,
      principal: { type: "group", groupId: IDS.analysts },
      principalLabel: "Groupe : Analystes",
      createdBy: "u-olivia",
      createdAt: at(days(13)),
    },
  ];

  const invitation = (
    n: number,
    email: string,
    role: OrganizationRole,
    status: Invitation["status"],
    offsetCreated: number,
    token?: string
  ): FakeWorld["invitations"][number] => {
    const createdAt = at(offsetCreated);
    const expiresAt = new Date(createdAt.getTime() + days(3));
    return {
      id: uuid(400 + n),
      organizationId: IDS.acme,
      email,
      role,
      status,
      expired: status === "pending" && expiresAt.getTime() < now,
      invitedBy: { userId: "u-olivia", name: "Olivia Bernard" },
      expiresAt,
      createdAt,
      ...(token ? { token } : {}),
    };
  };
  const invitations: FakeWorld["invitations"] = [
    invitation(1, "lea.roux@acme.test", "member", "pending", minutes(90), INVITE_NEW_TOKEN),
    invitation(2, "old.contact@acme.test", "admin", "pending", days(5)),
    invitation(3, "bob.lefevre@acme.test", "admin", "accepted", days(70)),
    invitation(4, "temp@acme.test", "member", "cancelled", days(12)),
    {
      ...invitation(5, "alice@acme.test", "admin", "pending", minutes(30), INVITE_EXISTING_TOKEN),
      organizationId: IDS.globex,
    },
  ];

  const oauthClients: OAuthClient[] = [
    {
      clientId: "ntscout",
      name: "NTScout",
      type: "public",
      service: "ntscout",
      audience: "urn:neotamia:service:ntscout",
      redirectUris: [RP_REDIRECT_URI, "https://ntscout.neotamia.test/auth/callback"],
      postLogoutRedirectUris: ["https://ntscout.neotamia.test/"],
      scopes: ["openid", "profile", "email", "offline_access", "ntscout:access"],
      skipConsent: false,
      disabled: false,
      uri: "https://ntscout.neotamia.test",
      icon: null,
      createdAt: at(days(140)),
      updatedAt: at(days(7)),
    },
    {
      clientId: "reporting-bot",
      name: "Robot de rapports",
      type: "confidential",
      service: "ntscout",
      audience: "urn:neotamia:service:ntscout",
      redirectUris: ["https://reports.neotamia.test/callback"],
      postLogoutRedirectUris: [],
      scopes: ["openid", "ntscout:access"],
      skipConsent: true,
      disabled: true,
      uri: null,
      icon: null,
      createdAt: at(days(60)),
      updatedAt: at(days(4)),
    },
  ];

  const signingKeys: SigningKey[] = [
    { kid: "kid-2026-10-01-a1b2", alg: "ES256", createdAt: at(days(85)), expiresAt: null, active: true },
    { kid: "kid-2026-07-03-c3d4", alg: "ES256", createdAt: at(days(175)), expiresAt: at(days(84)), active: false },
  ];

  const actions: [string, AuditEvent["outcome"], string, string | null][] = [
    ["invitation.created", "success", "invitation", IDS.acme],
    ["service_grant.created", "success", "service_grant", IDS.acme],
    ["iam.policy.created", "success", "policy", IDS.acme],
    ["iam.policy.attached", "success", "policy", IDS.acme],
    ["oauth.authorize", "success", "oauth_client", IDS.acme],
    ["oauth.consent.granted", "success", "oauth_client", IDS.acme],
    ["oauth.token.issued", "success", "oauth_client", IDS.acme],
    ["auth.sign_in", "failure", "user", null],
    ["member.role_changed", "denied", "membership", IDS.acme],
    ["organization.updated", "success", "organization", IDS.globex],
  ];
  const actors = [
    { userId: "u-olivia", label: "olivia.bernard@acme.test" },
    { userId: "u-bob", label: "bob.lefevre@acme.test" },
    { userId: "u-alice", label: "alice@acme.test" },
    { userId: "u-camille", label: "camille.martin@neotamia.test" },
  ];
  const audit: AuditEvent[] = Array.from({ length: 64 }, (_, index): AuditEvent => {
    const [action, outcome, resourceType, organizationId] = actions[index % actions.length] as (typeof actions)[number];
    const actor = actors[index % actors.length] as (typeof actors)[number];
    return {
      id: uuid(1000 + index),
      createdAt: at(minutes(7 + index * 47)),
      requestId: `5e1d2c3b-4a59-4687-9a0b-${String(index).padStart(12, "0")}`,
      actor: {
        type: "user" as const,
        userId: actor.userId,
        label: actor.label,
        clientId: action.startsWith("oauth.") ? "ntscout" : null,
      },
      action,
      outcome,
      resourceType,
      resourceId: uuid(2000 + index),
      organizationId,
      service:
        action.startsWith("oauth.") || action.startsWith("service_grant") || action.startsWith("iam.")
          ? "ntscout"
          : null,
      metadata: outcome === "denied" ? { reason: "role_insufficient", targetRole: "owner" } : { role: "member" },
    };
  });

  const sessions: FakeSession[] = [];
  const consents: FakeWorld["consents"] =
    scenario === "consented" ? [{ userId: "u-alice", clientId: "ntscout", organizationId: IDS.acme }] : [];

  return {
    now,
    users,
    organizations,
    memberships,
    invitations,
    sessions,
    services,
    catalog,
    grants,
    groups: [
      {
        id: IDS.analysts,
        organizationId: IDS.acme,
        name: "Analystes",
        createdAt: at(days(20)),
        updatedAt: at(days(20)),
      },
    ],
    groupMembers: [{ groupId: IDS.analysts, userId: "u-alice" }],
    policies,
    versions,
    attachments,
    oauthClients,
    consents,
    selections: [],
    signingKeys,
    emailJobs: [
      {
        id: uuid(901),
        template: "email.invitation",
        recipient: null,
        state: "failed",
        attempts: 5,
        maxAttempts: 5,
        lastErrorCode: "SMTP_REJECTED",
        createdAt: at(days(1)),
        nextAttemptAt: null,
        failedAt: at(minutes(90)),
      },
      {
        id: uuid(902),
        template: "email.password_reset",
        recipient: "z•••@neotamia.test",
        state: "retrying",
        attempts: 2,
        maxAttempts: 5,
        lastErrorCode: "SMTP_TIMEOUT",
        createdAt: at(minutes(5)),
        nextAttemptAt: new Date(now + minutes(1)),
        failedAt: null,
      },
    ],
    audit,
    resetTokens: [VALID_RESET_TOKEN],
  };
}

/** Builds the query Better Auth would sign for /sign-in (P7 step 2), with the fake signature. */
export function signedQuery(
  options: { clientId?: string; expiresInSeconds?: number; organizationId?: string; tampered?: boolean } = {}
): string {
  const params = new URLSearchParams({
    response_type: "code",
    client_id: options.clientId ?? "ntscout",
    redirect_uri: RP_REDIRECT_URI,
    scope: "openid profile email offline_access ntscout:access",
    resource: "urn:neotamia:service:ntscout",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    state: "state-p7",
    nonce: "nonce-p7",
  });
  if (options.organizationId) params.set("organization_id", options.organizationId);
  params.set("exp", String(Math.floor(Date.now() / 1000) + (options.expiresInSeconds ?? 600)));
  params.set("ba_iat", String(Date.now()));
  params.set("sig", options.tampered ? "tampered" : FAKE_SIGNATURE);
  return params.toString();
}
