import { beforeEach, describe, expect, test } from "bun:test";
import { Elysia, t } from "elysia";
import { NTAuthError, ntauth } from "@/index";
import { createResourceServer } from "../../../../tooling/e2e/resource-server/app";
import { ORGANIZATION_ID, SUBJECT, createFakeNTAuth, verifierOptions, type FakeNTAuth } from "../support/fake-ntauth";

let fake: FakeNTAuth;

beforeEach(async () => {
  fake = await createFakeNTAuth();
});

function get(app: { handle(request: Request): Promise<Response> }, path: string, token?: string) {
  return app.handle(
    new Request(`http://ntscout.test${path}`, token ? { headers: { authorization: `Bearer ${token}` } } : {})
  );
}

async function expectProblem(response: Response, status: number, code: string, challenge: string | null) {
  expect(response.status).toBe(status);
  expect(response.headers.get("content-type")).toBe("application/problem+json");
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(response.headers.get("www-authenticate")).toBe(challenge);
  const body = await response.json();
  expect(body).toEqual({
    type: code.toLowerCase().replaceAll("_", "-"),
    code,
    title: expect.any(String),
    status,
  });
}

describe("ntauth() plugin", () => {
  test("derives auth for the routes after it and leaves the routes before it public", async () => {
    const app = new Elysia()
      .get("/health", () => "ok")
      .use(ntauth(verifierOptions(fake)))
      .get("/me", ({ auth }) => ({ subject: auth.subject, organizationId: auth.organizationId }));

    expect((await get(app, "/health")).status).toBe(200);
    const response = await get(app, "/me", await fake.signAccessToken());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ subject: SUBJECT, organizationId: ORGANIZATION_ID });
    await expectProblem(await get(app, "/me"), 401, "AUTHENTICATION_REQUIRED", "Bearer");
  });

  test("answers an invalid token with RFC 9457 and RFC 6750", async () => {
    const app = new Elysia().use(ntauth(verifierOptions(fake))).get("/me", ({ auth }) => auth.subject);
    await expectProblem(
      await get(app, "/me", await fake.signAccessToken({ expiresIn: -60 })),
      401,
      "INVALID_TOKEN",
      'Bearer error="invalid_token"'
    );
  });

  test("authenticates before validation: an anonymous caller sees no schema error", async () => {
    const app = new Elysia()
      .use(ntauth(verifierOptions(fake)))
      .get("/items/:id", { params: t.Object({ id: t.Numeric() }) }, ({ params }) => params.id);
    await expectProblem(await get(app, "/items/not-a-number"), 401, "AUTHENTICATION_REQUIRED", "Bearer");
  });

  test("two plugins for two services are not deduplicated", async () => {
    const app = new Elysia()
      .group("/a", group => group.use(ntauth(verifierOptions(fake))).get("/", ({ auth }) => auth.subject))
      .group("/b", group =>
        group.use(ntauth(verifierOptions(fake, { service: "other" }))).get("/", ({ auth }) => auth.subject)
      );
    const token = await fake.signAccessToken();
    expect((await get(app, "/a/", token)).status).toBe(200);
    expect((await get(app, "/b/", token)).status).toBe(401);
  });

  test("exposes the verifier for invalidation", async () => {
    const app = new Elysia().use(ntauth(verifierOptions(fake))).get("/me", ({ auth, ntauthVerifier }) => {
      ntauthVerifier.invalidate({ subject: auth.subject, organizationId: auth.organizationId });
      return "ok";
    });
    const token = await fake.signAccessToken();
    await get(app, "/me", token);
    await get(app, "/me", token);
    expect(fake.callsTo("/api/v1/iam/effective-policies")).toHaveLength(2);
  });

  test("an error hook of the service registered before the plugin takes over NTAuthError", async () => {
    const app = new Elysia()
      .onError(({ error }) => {
        if (error instanceof NTAuthError) return error.toResponse({ requestId: "req-1" });
      })
      .use(ntauth(verifierOptions(fake)))
      .get("/me", ({ auth }) => auth.subject);
    const response = await get(app, "/me");
    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ code: "AUTHENTICATION_REQUIRED", requestId: "req-1" });
  });

  test("extensions such as a request id can be added by the service's own error hook", () => {
    const problem = new NTAuthError("FORBIDDEN").toProblem({ requestId: "r-1", code: "ignored" });
    expect(problem).toEqual({
      requestId: "r-1",
      type: "forbidden",
      code: "FORBIDDEN",
      title: "Forbidden",
      status: 403,
    });
  });
});

describe("test resource server: GET /reports/:id", () => {
  test("allows a reader of the report", async () => {
    const response = await get(
      createResourceServer(verifierOptions(fake)),
      "/reports/42",
      await fake.signAccessToken()
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ id: "42", organizationId: ORGANIZATION_ID, readBy: SUBJECT });
  });

  test("forbids a subject without the permission, without a challenge", async () => {
    fake.subject(SUBJECT, ORGANIZATION_ID).statements = [];
    await expectProblem(
      await get(createResourceServer(verifierOptions(fake)), "/reports/42", await fake.signAccessToken()),
      403,
      "FORBIDDEN",
      null
    );
  });

  test("requires the ntscout:access scope", async () => {
    await expectProblem(
      await get(
        createResourceServer(verifierOptions(fake)),
        "/reports/42",
        await fake.signAccessToken({ claims: { scope: "openid" } })
      ),
      403,
      "INSUFFICIENT_SCOPE",
      'Bearer error="insufficient_scope", scope="ntscout:access"'
    );
  });

  test("answers 503 NTAUTH_UNAVAILABLE when NTAuth is down", async () => {
    fake.state.policiesMode = "error";
    await expectProblem(
      await get(createResourceServer(verifierOptions(fake)), "/reports/42", await fake.signAccessToken()),
      503,
      "NTAUTH_UNAVAILABLE",
      null
    );
  });
});
