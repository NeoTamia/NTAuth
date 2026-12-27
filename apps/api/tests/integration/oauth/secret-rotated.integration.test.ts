// SEC-15 and TM-19 (NTAUTH-128, T4): after a BETTER_AUTH_SECRETS rotation the operator runs
// `bun run auth:secret-rotated`. A scheduled rotation keeps sessions and refresh families and only
// writes `auth.secret.rotated`; an emergency rotation also deletes every session, and with
// `--revoke-offline-families` ends the `offline_access` families too (user.auth_generation first,
// V2-04), with both counts in the audit.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { DomainError, schema } from "@neotamia/ntauth-database";
import { eq } from "drizzle-orm";
import { oauthBindingOf } from "@/auth/oauth";
import { runSecretRotatedCli } from "@/cli/secret-rotated";
import type { Runtime } from "@/runtime";
import { testApiEnv } from "../../support/env";
import {
  backend,
  browser,
  createOAuthRuntime,
  exchangeCode,
  prepareOAuthWorld,
  refresh,
  runAuthorization,
  type OAuthFixture,
} from "./support";

const ONLINE_SCOPES = "openid profile email ntscout:access";
const secret = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64");
const SECRETS = `7:${secret()},6:${secret()}`;

let runtime: Runtime;
let fixture: OAuthFixture;

beforeAll(async () => {
  runtime = await createOAuthRuntime();
});
afterAll(async () => {
  await runtime.close();
});
beforeEach(async () => {
  fixture = await prepareOAuthWorld(runtime);
});

async function verifyCode(token: string): Promise<string> {
  const verifier = oauthBindingOf(runtime.auth)?.runtime.verifier;
  if (!verifier) throw new Error("OAuth extension missing");
  try {
    await verifier.verify(token);
    return "ok";
  } catch (error) {
    if (error instanceof DomainError) return error.code;
    throw error;
  }
}

/** A browser session with an online access token, and an offline_access family. */
async function world() {
  const client = browser(runtime);
  const online = await exchangeCode(
    backend(runtime),
    await runAuthorization(client, fixture.alice, { select: fixture.acme.id, scope: ONLINE_SCOPES })
  );
  const offline = await exchangeCode(
    backend(runtime),
    await runAuthorization(client, fixture.alice, { select: fixture.beta.id })
  );
  expect(online.status).toBe(200);
  expect(offline.status).toBe(200);
  return { client, online: online.body.access_token, offline: offline.body };
}

async function run(...argv: string[]) {
  const lines: string[] = [];
  const code = await runSecretRotatedCli(
    argv,
    () => testApiEnv({ BETTER_AUTH_SECRETS: SECRETS }),
    line => lines.push(line)
  );
  return { code, output: lines.join("\n") };
}

async function rotationEvents() {
  return runtime.connection.db
    .select()
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.action, "auth.secret.rotated"));
}

async function generationOf(userId: string): Promise<number | undefined> {
  const [row] = await runtime.connection.db
    .select({ generation: schema.user.authGeneration })
    .from(schema.user)
    .where(eq(schema.user.id, userId));
  return row?.generation;
}

describe("SEC-15 auth:secret-rotated (NTAUTH-128)", () => {
  test("SEC-15 a scheduled rotation keeps sessions and families and records the active version", async () => {
    const { client, online, offline } = await world();
    const { code, output } = await run("--mode", "scheduled");
    expect(code).toBe(0);
    expect(output).not.toContain(SECRETS.split(",")[0]?.slice(2) ?? "?");

    expect((await client.get("/api/v1/me")).status).toBe(200);
    expect(await verifyCode(online)).toBe("ok");
    expect((await refresh(backend(runtime), offline.refresh_token)).status).toBe(200);
    const events = await rotationEvents();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      outcome: "success",
      actorType: "system",
      resourceType: "auth_secret",
      resourceId: "7",
      metadata: { mode: "scheduled", activeVersion: 7, revokedSessions: 0, revokedRefreshTokens: 0 },
    });
  });

  test("SEC-15 an emergency rotation deletes every session; offline families survive without the option", async () => {
    const { client, online, offline } = await world();
    const adminSession = await browser(runtime).post("/api/auth/sign-in/email", {
      email: fixture.admin.email,
      password: fixture.admin.password,
    });
    expect(adminSession.status).toBe(200);
    const sessions = (await runtime.connection.db.select().from(schema.session)).length;
    expect(sessions).toBeGreaterThanOrEqual(2);

    expect((await run("--mode", "emergency")).code).toBe(0);
    expect(await runtime.connection.db.select().from(schema.session)).toEqual([]);
    expect((await client.get("/api/v1/me")).status).toBe(401);
    // The session-bound access token ends with its session; the offline family lives on.
    expect(await verifyCode(online)).toBe("INVALID_TOKEN");
    expect(await verifyCode(offline.access_token)).toBe("ok");
    expect((await refresh(backend(runtime), offline.refresh_token)).status).toBe(200);
    expect((await rotationEvents())[0]?.metadata).toEqual({
      mode: "emergency",
      activeVersion: 7,
      revokedSessions: sessions,
      revokedRefreshTokens: 0,
    });
  });

  test("SEC-15 an emergency rotation with --revoke-offline-families ends the families too, generation first", async () => {
    const { offline } = await world();
    const before = await generationOf(fixture.alice.id);
    const live = await runtime.connection.db
      .select({ id: schema.oauthRefreshToken.id, revoked: schema.oauthRefreshToken.revoked })
      .from(schema.oauthRefreshToken);
    const families = live.filter(row => row.revoked === null).length;
    expect(families).toBeGreaterThan(0);

    const { code, output } = await run("--mode", "emergency", "--revoke-offline-families");
    expect(code).toBe(0);
    expect(output).toContain(`${families} refresh`);
    expect(await generationOf(fixture.alice.id)).toBe((before ?? 0) + 1);
    expect((await refresh(backend(runtime), offline.refresh_token)).body).toMatchObject({ error: "invalid_grant" });
    expect(await verifyCode(offline.access_token)).toBe("INVALID_TOKEN");
    expect((await rotationEvents())[0]?.metadata).toMatchObject({
      mode: "emergency",
      revokedRefreshTokens: families,
    });
  });

  test("SEC-15 a usage error changes nothing: no mode, unknown mode, or the family option on a scheduled rotation", async () => {
    const { client } = await world();
    for (const argv of [[], ["--mode", "later"], ["--mode", "scheduled", "--revoke-offline-families"]]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each call is checked on its own.
      expect((await run(...argv)).code).toBe(2);
    }
    expect((await client.get("/api/v1/me")).status).toBe(200);
    expect(await rotationEvents()).toEqual([]);
  });
});
