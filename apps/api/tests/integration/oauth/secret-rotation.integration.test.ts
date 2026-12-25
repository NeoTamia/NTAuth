// SEC-15 (Better Auth part, S0 point 7): signing keys created under `1:A` keep working after a restart
// with `2:B,1:A`; sessions and signed queries of A are refused; retiring A while a key needs it stops
// the API at startup instead of turning every token request into a 500.
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose.
import { afterAll, describe, expect, test } from "bun:test";
import { assertSigningKeysDecryptable } from "@/auth/better-auth";
import { oauthBindingOf } from "@/auth/oauth";
import type { Runtime } from "@/runtime";
import { createTestRuntime } from "../../support/runtime";
import {
  authorizationUrl,
  backend,
  browser,
  exchangeCode,
  nextLocation,
  prepareOAuthWorld,
  refresh,
  runAuthorization,
  signIn,
} from "./support";

const secret = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64");
const A = `1:${secret()}`;
const B = `2:${secret()}`;
const runtimes: Runtime[] = [];

afterAll(async () => {
  for (const runtime of runtimes) await runtime.close();
});

describe("SEC-15 BETTER_AUTH_SECRETS rotation", () => {
  test("SEC-15 keys under 1:A, restart with 2:B,1:A, then 2:B alone is refused at startup", async () => {
    const first = await createTestRuntime({ env: { BETTER_AUTH_SECRETS: A } });
    runtimes.push(first);
    const fixture = await prepareOAuthWorld(first);
    const { schema } = await import("@neotamia/ntauth-database");
    await first.connection.db.delete(schema.jwks);
    const flow = await runAuthorization(browser(first), fixture.alice, { select: fixture.acme.id });
    const tokens = (await exchangeCode(backend(first), flow)).body;
    const oldSession = await signIn(first, fixture.alice);
    const pending = nextLocation(await browser(first).get((await authorizationUrl()).url)).search.slice(1);

    const second = await createTestRuntime({ env: { BETTER_AUTH_SECRETS: `${B},${A}` }, reset: false });
    runtimes.push(second);
    oauthBindingOf(second.auth)?.useDirectory(fixture.world.double);
    await assertSigningKeysDecryptable(second.auth, second.connection.db);
    expect((await refresh(backend(second), tokens.refresh_token)).status).toBe(200);
    const again = await runAuthorization(browser(second), fixture.alice, { select: fixture.acme.id });
    expect((await exchangeCode(backend(second), again)).status).toBe(200);

    const cookie = [...oldSession.cookies].map(([name, value]) => `${name}=${value}`).join("; ");
    const stale = await browser(second).get<unknown>("/api/auth/get-session", { headers: { cookie } });
    expect(stale.body).toBeNull();
    const signedUnderA = await browser(second).post("/api/auth/sign-in/email", {
      email: fixture.alice.email,
      password: fixture.alice.password,
      oauth_query: pending,
    });
    expect(signedUnderA.status).toBe(400);

    const third = await createTestRuntime({ env: { BETTER_AUTH_SECRETS: B }, reset: false });
    runtimes.push(third);
    await expect(assertSigningKeysDecryptable(third.auth, third.connection.db)).rejects.toThrow(
      /cannot be decrypted with BETTER_AUTH_SECRETS/
    );
  });
});
