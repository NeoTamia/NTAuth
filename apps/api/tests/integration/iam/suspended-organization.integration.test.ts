// V2-07 (audit v2): a suspended organization is read-only for its own owners and administrators, in
// IAM too; an elevated platform administrator may still change it (spec 5.4, docs/v2/l2.md).
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createLogger } from "@neotamia/ntauth-observability";
import type { Runtime } from "@/runtime";
import { createTestAccessTokens } from "../../support/access-token";
import { TEST_ISSUER } from "../../support/env";
import { createTestRuntime } from "../../support/runtime";
import { READ_DOCUMENT, createIamWorld, type IamWorld } from "./world";

let runtime: Runtime;
let world: IamWorld;

beforeAll(async () => {
  const tokens = await createTestAccessTokens(TEST_ISSUER);
  runtime = await createTestRuntime({
    overrides: { accessTokenVerifier: tokens.verifier, logger: createLogger("api", { minLevel: "error" }) },
  });
  world = await createIamWorld(runtime, tokens);
});

afterAll(async () => {
  await runtime.close();
});

describe("V2-07 IAM of a suspended organization", () => {
  test("SEC-29 V2-07 owners and admins cannot change it, the platform administrator can", async () => {
    const { acme, people, clients } = world;
    // Created while active, to be changed during the suspension.
    const policy = await clients.admin.post<{ id: string }>(`/api/v1/organizations/${acme.id}/policies`, {
      service: "ntscout",
      name: "V2-07 active-era policy",
      document: READ_DOCUMENT,
    });
    const group = await clients.admin.post<{ id: string }>(`/api/v1/organizations/${acme.id}/groups`, {
      name: "V2-07 group",
    });
    expect([policy.status, group.status]).toEqual([201, 201]);
    expect(
      (await clients.platformAdmin.patch(`/api/v1/organizations/${acme.id}`, { status: "suspended" })).status
    ).toBe(200);

    const refused = [
      await clients.owner.post(`/api/v1/organizations/${acme.id}/service-grants`, {
        service: "ntscout",
        userId: people.alice.id,
      }),
      await clients.admin.post(`/api/v1/organizations/${acme.id}/policies`, {
        service: "ntscout",
        name: "V2-07 suspended-era policy",
        document: READ_DOCUMENT,
      }),
      await clients.admin.post(`/api/v1/policies/${policy.body.id}/attachments`, {
        principal: { type: "user", userId: people.alice.id },
      }),
      await clients.admin.post(`/api/v1/organizations/${acme.id}/groups`, { name: "V2-07 other group" }),
      await clients.admin.patch(`/api/v1/groups/${group.body.id}`, { name: "V2-07 renamed" }),
      await clients.owner.delete(`/api/v1/groups/${group.body.id}`),
    ];
    for (const response of refused) {
      expect({ status: response.status, detail: (response.body as { detail?: string }).detail }).toEqual({
        status: 403,
        detail: "The organization is suspended",
      });
    }
    // Reads stay open to them.
    expect((await clients.admin.get(`/api/v1/organizations/${acme.id}/policies?service=ntscout`)).status).toBe(200);
    // The platform administrator acts on a suspended organization.
    expect((await clients.platformAdmin.patch(`/api/v1/groups/${group.body.id}`, { name: "V2-07 by PA" })).status).toBe(
      200
    );
  });
});
