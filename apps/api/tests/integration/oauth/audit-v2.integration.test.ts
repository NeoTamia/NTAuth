// Low findings of the v2 security audit on the OAuth protocol layer (V2-06, V2-12, V2-13, V2-14).
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import type { Runtime } from "@/runtime";
import {
  backend,
  browser,
  createOAuthRuntime,
  exchangeCode,
  formPost,
  prepareOAuthWorld,
  runAuthorization,
  setUserStatus,
  type OAuthFixture,
} from "./support";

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

async function accessToken(): Promise<string> {
  const flow = await runAuthorization(browser(runtime), fixture.alice, { select: fixture.acme.id });
  const tokens = await exchangeCode(backend(runtime), flow);
  expect(tokens.status).toBe(200);
  return tokens.body.access_token;
}

const userinfo = async (authorization: string) =>
  (await backend(runtime).get("/api/auth/oauth2/userinfo", { headers: { authorization } })).status;

describe("V2-13 userinfo Authorization header", () => {
  test("SEC-24 V2-13 a bare token or another scheme is refused, for a suspended user too", async () => {
    const token = await accessToken();
    expect(await userinfo(`Bearer ${token}`)).toBe(200);
    for (const header of [token, `DPoP ${token}`, `Basic ${token}`, "Bearer", `Bearer  ${token} x`]) {
      expect({ header: header.slice(0, 12), status: await userinfo(header) }).toEqual({
        header: header.slice(0, 12),
        status: 401,
      });
    }
    await setUserStatus(runtime, fixture.alice.id, "suspended");
    expect(await userinfo(`Bearer ${token}`)).toBe(401);
    expect(await userinfo(token)).toBe(401);
  });

  test("SEC-24 V2-13 a revoked access token is refused whatever the header shape", async () => {
    const token = await accessToken();
    const revoked = await formPost(backend(runtime), "/api/auth/oauth2/revoke", {
      client_id: "ntscout",
      token,
      token_type_hint: "access_token",
    });
    expect(revoked.status).toBe(200);
    expect(await userinfo(`Bearer ${token}`)).toBe(401);
    expect(await userinfo(token)).toBe(401);
  });
});
