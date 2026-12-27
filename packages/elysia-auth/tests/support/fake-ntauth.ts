// Fake NTAuth for unit tests. Tokens follow the format measured on Better Auth 1.7.32 (spike S0):
// header `{ typ: "at+jwt", alg: "ES256", kid }`, `iss = <origin>/api/auth`, `aud` as a list with the
// userinfo endpoint, a 32-character `jti`, `organization_id` and `service`, and no `policies_etag`.
import { NTSCOUT_AUDIENCE, NTSCOUT_SERVICE, type PolicyStatement } from "@neotamia/permissions";
import { SignJWT, exportJWK, generateKeyPair, jwtVerify, type CryptoKey, type JWK, type JWTPayload } from "jose";

export const ORIGIN = "https://auth.example.test";
export const ISSUER = `${ORIGIN}/api/auth`;
export const JWKS_URL = `${ISSUER}/jwks`;
export const EFFECTIVE_POLICIES_URL = `${ORIGIN}/api/v1/iam/effective-policies`;
export const AUDIENCE = NTSCOUT_AUDIENCE;
export const SERVICE = NTSCOUT_SERVICE;
export const ORGANIZATION_ID = "5b0c2f4e-8d1a-4c3b-9e7f-1a2b3c4d5e6f";
export const SUBJECT = "Yq3vH0bKp9sXz2LmN7cRt4Ue";

export function randomId(length = 32): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from(crypto.getRandomValues(new Uint8Array(length)), byte => alphabet[byte % alphabet.length]).join("");
}

export const READ_REPORTS: PolicyStatement = {
  sid: "ReadReports",
  effect: "Allow",
  actions: ["ntscout:report:read"],
  resources: ["ntscout:report:*"],
};

export interface Subject {
  statements: PolicyStatement[];
  name: string;
  email: string;
  emailVerified: boolean;
  slug: string;
  role: "owner" | "admin" | "member";
}

export interface FetchCall {
  url: URL;
  headers: Headers;
}

type Mode = "ok" | "unauthorized" | "forbidden" | "error" | "hang" | "network" | "invalid-json";

export interface AccessTokenOptions {
  claims?: Record<string, unknown>;
  omit?: string[];
  header?: Record<string, unknown>;
  key?: CryptoKey;
  /** Seconds from now; negative for an expired token. */
  expiresIn?: number;
  issuedAt?: number;
}

async function etagOf(value: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(value)));
  return `"${Buffer.from(digest).toString("hex")}"`;
}

export async function createFakeNTAuth() {
  const signing = await generateKeyPair("ES256", { extractable: true });
  const publicJwk: JWK = { ...(await exportJWK(signing.publicKey)), kid: "key-1", alg: "ES256", use: "sig" };
  const jwks = { keys: [publicJwk] };
  const subjects = new Map<string, Subject>();
  const revokedJti = new Set<string>();
  const calls: FetchCall[] = [];
  const state = { jwksMode: "ok" as Mode, policiesMode: "ok" as Mode, weakEtag: false };

  function subject(sub: string, organizationId: string): Subject {
    const key = `${sub}:${organizationId}`;
    let entry = subjects.get(key);
    if (!entry) {
      entry = {
        statements: [READ_REPORTS],
        name: "Alice Martin",
        email: "alice@example.test",
        emailVerified: true,
        slug: "acme",
        role: "member",
      };
      subjects.set(key, entry);
    }
    return entry;
  }

  async function signAccessToken(options: AccessTokenOptions = {}): Promise<string> {
    const now = options.issuedAt ?? Math.floor(Date.now() / 1000);
    const claims: JWTPayload & Record<string, unknown> = {
      iss: ISSUER,
      sub: SUBJECT,
      aud: [AUDIENCE, `${ISSUER}/oauth2/userinfo`],
      azp: "ntscout-web",
      client_id: "ntscout-web",
      scope: "openid offline_access ntscout:access",
      sid: randomId(32),
      jti: randomId(32),
      iat: now,
      exp: now + (options.expiresIn ?? 900),
      organization_id: ORGANIZATION_ID,
      service: SERVICE,
      ...options.claims,
    };
    for (const key of options.omit ?? []) delete claims[key];
    return new SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: "key-1", ...options.header } as { alg: string })
      .sign(options.key ?? signing.privateKey);
  }

  async function effectivePolicies(request: Request): Promise<Response> {
    const token = /^Bearer (.+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
    if (!token) return new Response(null, { status: 401 });
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, signing.publicKey, { issuer: ISSUER, typ: "at+jwt" }));
    } catch {
      return new Response(null, { status: 401 });
    }
    if (revokedJti.has(String(payload.jti))) return new Response(null, { status: 401 });
    const url = new URL(request.url);
    const organizationId = url.searchParams.get("organization_id") ?? "";
    const service = url.searchParams.get("service") ?? "";
    if (organizationId !== payload.organization_id || service !== payload.service) {
      return new Response(null, { status: 403 });
    }
    const sub = String(payload.sub);
    const entry = subject(sub, organizationId);
    const content = {
      organizationId,
      service,
      subjectUserId: sub,
      policies: [
        {
          id: "0d9e2f7a-3b4c-4d5e-8f60-718293a4b5c6",
          name: "Readers",
          version: 1,
          documentHash: "a".repeat(64),
          statements: entry.statements,
        },
      ],
      statements: entry.statements,
      conditionContext: {
        user: { id: sub, name: entry.name, email: entry.email, email_verified: entry.emailVerified },
        organization: { id: organizationId, slug: entry.slug, role: entry.role },
        service: { key: service },
      },
    };
    const etag = await etagOf(content);
    const headers = {
      "content-type": "application/json",
      "cache-control": "private, no-cache",
      etag: state.weakEtag ? `W/${etag}` : etag,
    };
    const ifNoneMatch = request.headers.get("if-none-match");
    if (ifNoneMatch === etag || ifNoneMatch === `W/${etag}`) return new Response(null, { status: 304, headers });
    return new Response(JSON.stringify({ etag, ...content }), { status: 200, headers });
  }

  async function answer(mode: Mode, signal: AbortSignal | null | undefined, ok: () => Promise<Response>) {
    switch (mode) {
      case "hang":
        return new Promise<Response>((_, reject) => {
          signal?.addEventListener("abort", () => reject(signal.reason));
        });
      case "network":
        throw new TypeError("fetch failed");
      case "error":
        return new Response("upstream failure", { status: 502 });
      case "unauthorized":
        return new Response(null, { status: 401 });
      case "forbidden":
        return new Response(null, { status: 403 });
      case "invalid-json":
        return new Response("{", { status: 200, headers: { "content-type": "application/json" } });
      default:
        return ok();
    }
  }

  const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    calls.push({ url, headers: new Headers(request.headers) });
    if (url.origin === ORIGIN && url.pathname === "/api/auth/jwks") {
      return answer(state.jwksMode, init?.signal, async () => Response.json(jwks));
    }
    if (url.origin === ORIGIN && url.pathname === "/api/v1/iam/effective-policies") {
      return answer(state.policiesMode, init?.signal, () => effectivePolicies(request));
    }
    return new Response(null, { status: 404 });
  };

  return {
    fetch,
    jwks,
    calls,
    state,
    signAccessToken,
    subject,
    revoke: (jti: string) => revokedJti.add(jti),
    callsTo: (path: string) => calls.filter(call => call.url.pathname === path),
  };
}

export type FakeNTAuth = Awaited<ReturnType<typeof createFakeNTAuth>>;

/** Options of a verifier wired to the fake server, as a service would write them. */
export function verifierOptions(fake: FakeNTAuth, extra: Record<string, unknown> = {}) {
  return { baseUrl: ORIGIN, audience: AUDIENCE, service: SERVICE, fetch: fake.fetch, ...extra };
}

export function bearer(token: string, path = "/reports/42"): Request {
  return new Request(`https://ntscout.example.test${path}`, { headers: { authorization: `Bearer ${token}` } });
}
