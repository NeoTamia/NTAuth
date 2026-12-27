// oxlint-disable eslint/no-await-in-loop -- events are written one after another so their order is known.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { AUDIT_EXPORT_TRUNCATED_HEADER } from "@neotamia/ntauth-contracts";
import { recordAudit } from "@neotamia/ntauth-database";
import { exportAuditEvents } from "@neotamia/ntauth-database/repositories/organizations";
import { insertTestService, resetDatabase } from "@neotamia/ntauth-database/test-support";
import { createTestClock, DAY, fixtures } from "@neotamia/ntauth-test-utils";
import { sql } from "drizzle-orm";
import { browser } from "../../support/runtime";
import { auditRows, createL2Runtime, organizationWith, platformAdmin, signedInUser } from "./support";

const clock = createTestClock(new Date());
const { runtime } = await createL2Runtime(clock);
const db = runtime.connection.db;

afterAll(async () => {
  await runtime.close();
});

beforeEach(async () => {
  await resetDatabase(db);
  clock.set(new Date());
});

type Page = {
  items: {
    id: string;
    action: string;
    outcome: string;
    metadata: Record<string, unknown>;
    actor: { label: string | null };
  }[];
  nextCursor: string | null;
};

async function event(input: {
  organizationId?: string;
  service?: string;
  action?: "member.role_changed" | "invitation.created";
  outcome?: "success" | "denied";
  actorUserId?: string;
  metadata?: Record<string, string>;
}) {
  await recordAudit(db, {
    action: input.action ?? "member.role_changed",
    outcome: input.outcome ?? "success",
    actor: input.actorUserId ? { type: "user", userId: input.actorUserId } : { type: "system" },
    requestId: crypto.randomUUID(),
    resourceType: "organization_member",
    organizationId: input.organizationId ?? null,
    service: input.service ?? null,
    metadata: input.metadata ?? {},
  });
}

describe("P10 audit reads", () => {
  test("P10 an owner filters their organization's audit and pages with a stable cursor", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "admin"]);
    const [owner, admin] = members as [(typeof members)[number], (typeof members)[number]];
    const { organization: other } = await organizationWith(runtime, ["owner"]);
    for (let index = 0; index < 5; index += 1) {
      await event({
        organizationId: organization.id,
        actorUserId: admin.id,
        metadata: { from: "member", to: `x${index}` },
      });
    }
    await event({
      organizationId: organization.id,
      action: "invitation.created",
      outcome: "denied",
      actorUserId: owner.id,
    });
    await event({ organizationId: other.id });

    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const path: string = `/api/v1/audit-events?organizationId=${organization.id}&limit=2${cursor ? `&cursor=${cursor}` : ""}`;
      const page = await owner.client.get<Page>(path);
      expect(page.status).toBe(200);
      seen.push(...page.body.items.map(item => item.id));
      cursor = page.body.nextCursor;
    } while (cursor);
    expect(seen).toHaveLength(6);
    expect(new Set(seen).size).toBe(6);

    const byActor = await owner.client.get<Page>(
      `/api/v1/audit-events?organizationId=${organization.id}&actorUserId=${admin.id}`
    );
    expect(byActor.body.items).toHaveLength(5);
    expect(byActor.body.items[0]?.actor.label).toBe(admin.name);
    const denied = await owner.client.get<Page>(
      `/api/v1/audit-events?organizationId=${organization.id}&outcome=denied`
    );
    expect(denied.body.items.map(item => item.action)).toEqual(["invitation.created"]);
    const prefix = await owner.client.get<Page>(
      `/api/v1/audit-events?organizationId=${organization.id}&action=member.*`
    );
    expect(prefix.body.items).toHaveLength(5);
    // Without a filter the reader gets their own scopes only.
    const scoped = await owner.client.get<Page>("/api/v1/audit-events");
    expect(scoped.body.items).toHaveLength(6);
    const period = await owner.client.get<Page>(
      `/api/v1/audit-events?organizationId=${organization.id}&from=${new Date(Date.now() + DAY).toISOString()}`
    );
    expect(period.body.items).toEqual([]);
  });

  test("SEC-27 metadata is filtered by the allowlist on read too", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    await db.execute(sql`
      insert into audit_events (actor_type, action, resource_type, organization_id, outcome, request_id, metadata)
      values ('system', 'member.role_changed', 'organization_member', ${organization.id}, 'success', ${crypto.randomUUID()},
        ${sql.raw(`'${JSON.stringify({ from: "member", password: "hunter2-secret", token: "abc" })}'`)}::jsonb)
    `);
    const page = await members[0]!.client.get<Page>(`/api/v1/audit-events?organizationId=${organization.id}`);
    expect(page.body.items[0]?.metadata).toEqual({ from: "member" });
  });

  test("members, outsiders and anonymous readers are refused; a platform administrator needs the elevation", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner", "member"]);
    const member = members[1]!;
    expect((await member.client.get("/api/v1/audit-events")).problem?.code).toBe("FORBIDDEN");
    expect((await member.client.get(`/api/v1/audit-events?organizationId=${organization.id}`)).problem?.code).toBe(
      "NOT_FOUND"
    );
    expect((await browser(runtime).get("/api/v1/audit-events")).problem?.code).toBe("AUTHENTICATION_REQUIRED");

    const sleepy = await platformAdmin(runtime, clock, { elevated: false });
    expect((await sleepy.client.get("/api/v1/audit-events")).problem?.code).toBe("MFA_CHALLENGE_REQUIRED");
    const platform = await platformAdmin(runtime, clock);
    await event({});
    const all = await platform.client.get<Page>("/api/v1/audit-events");
    expect(all.status).toBe(200);
    expect(all.body.items.length).toBeGreaterThan(0);
  });

  test("a service owner reads the events of their service only", async () => {
    const owner = await signedInUser(runtime);
    const service = await insertTestService(db, { key: fixtures.serviceKey(), ownerUserId: owner.id });
    const otherOwner = await signedInUser(runtime);
    const other = await insertTestService(db, { key: fixtures.serviceKey(), ownerUserId: otherOwner.id });
    await event({ service: service.key });
    await event({ service: other.key });
    const own = await owner.client.get<Page>(`/api/v1/audit-events?service=${service.key}`);
    expect(own.body.items).toHaveLength(1);
    expect((await owner.client.get(`/api/v1/audit-events?service=${other.key}`)).problem?.code).toBe("FORBIDDEN");
    const scopes = await owner.client.get<{ platform: boolean; services: string[]; organizations: unknown[] }>(
      "/api/v1/audit-events/scopes"
    );
    expect(scopes.body).toEqual({ platform: false, services: [service.key], organizations: [] });
  });

  test("P10 export is NDJSON of the current filters, audited, with the truncation header", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    for (let index = 0; index < 3; index += 1) await event({ organizationId: organization.id });
    // The shared test client parses any `*json*` body as one JSON document, so read NDJSON directly.
    const cookie = [...members[0]!.client.cookies].map(([name, value]) => `${name}=${value}`).join("; ");
    const response = await runtime.app.handle(
      new Request(`https://auth.example.test/api/v1/audit-events/export?organizationId=${organization.id}`, {
        headers: { cookie },
      })
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toStartWith("application/x-ndjson");
    expect(response.headers.get(AUDIT_EXPORT_TRUNCATED_HEADER)).toBe("false");
    expect(response.headers.get("x-request-id")).toMatch(/^[0-9a-f-]{36}$/);
    const lines = (await response.text())
      .trim()
      .split("\n")
      .map(line => JSON.parse(line) as { organizationId: string });
    expect(lines).toHaveLength(3);
    expect(lines.every(line => line.organizationId === organization.id)).toBe(true);
    const [exported] = await auditRows(runtime, "audit.exported");
    expect(exported?.metadata).toEqual({ rows: 3, truncated: false });

    const truncated = await exportAuditEvents(
      db,
      { kind: "platform" },
      { organizationId: organization.id },
      clock.now(),
      2
    );
    expect(truncated.events).toHaveLength(2);
    expect(truncated.truncated).toBe(true);
  });

  test("events older than the 365-day retention are not served", async () => {
    const { organization, members } = await organizationWith(runtime, ["owner"]);
    await event({ organizationId: organization.id });
    await db.execute(sql`
      insert into audit_events (actor_type, action, resource_type, organization_id, outcome, request_id, created_at)
      values ('system', 'member.role_changed', 'organization_member', ${organization.id}, 'success', ${crypto.randomUUID()},
        now() - interval '366 days')
    `);
    const page = await members[0]!.client.get<Page>(`/api/v1/audit-events?organizationId=${organization.id}`);
    expect(page.body.items).toHaveLength(1);
  });
});
