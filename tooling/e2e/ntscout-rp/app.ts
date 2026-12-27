// Test relying party (spec 6.4): the smallest BFF NTScout could be. It holds the OAuth state on the
// server, sends the browser to NTAuth with PKCE S256, `state` and `nonce`, checks them on the
// callback, exchanges the code, verifies the ID token, calls the test resource server with the
// access token, refreshes and logs out (RP-initiated logout). Tokens never reach the browser.
//
// `/login?offline=0` asks for the grant without `offline_access`: no refresh token is issued.
//
// `/__rp/*` routes are test probes: they report what the RP saw (never a token) and replay a code
// or a rotated refresh token for the negative scenarios of SEC-08 and SEC-21.
//
// `tooling/` is not a workspace: `jose` is resolved from the elysia-auth package's directory.
import { createRemoteJWKSet, decodeJwt, jwtVerify } from "../../../packages/elysia-auth/node_modules/jose";

export interface RelyingPartyOptions {
  /** NTAuth issuer, exactly `AUTH_BASE_URL` (`<origin>/api/auth`). */
  issuer: string;
  clientId: string;
  /** Public origin of this RP (https), the base of its redirect URIs. */
  origin: string;
  /** Base URL of the test resource server (`GET /reports/:id`). */
  resourceServer: string;
  scope?: string;
  resource?: string;
}

interface PendingAuthorization {
  state: string;
  nonce: string;
  verifier: string;
}

interface TokenSet {
  accessToken: string;
  refreshToken: string | undefined;
  idToken: string;
}

interface RpSession {
  pending: Map<string, PendingAuthorization>;
  tokens: TokenSet | undefined;
  /** Every token response, for the probes: the code and refresh token used, and the outcome. */
  exchanges: { grant: "authorization_code" | "refresh_token"; status: number; error?: string }[];
  lastCode: { code: string; verifier: string } | undefined;
  previousRefreshToken: string | undefined;
  callbacksRefused: string[];
}

const SESSION_COOKIE = "ntscout_rp_session";

function randomToken(bytes = 32): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64url");
}

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return Buffer.from(digest).toString("base64url");
}

function escapeHtml(value: string): string {
  return value.replaceAll(/[&<>"']/g, char => `&#${char.charCodeAt(0)};`);
}

function page(title: string, body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(
    `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head>` +
      `<body><h1>${escapeHtml(title)}</h1>${body}</body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...headers } }
  );
}

function redirect(location: string, headers: Record<string, string> = {}): Response {
  return new Response(null, { status: 302, headers: { location, "cache-control": "no-store", ...headers } });
}

export function createRelyingParty(options: RelyingPartyOptions) {
  const scope = options.scope ?? "openid profile email offline_access ntscout:access";
  const resource = options.resource ?? "urn:neotamia:service:ntscout";
  const redirectUri = `${options.origin}/callback`;
  const postLogoutRedirectUri = `${options.origin}/signed-out`;
  const jwks = createRemoteJWKSet(new URL(`${options.issuer}/jwks`));
  const sessions = new Map<string, RpSession>();

  function sessionOf(request: Request): { id: string; session: RpSession; created: boolean } {
    const cookie = request.headers.get("cookie") ?? "";
    const id = /(?:^|;\s*)ntscout_rp_session=([A-Za-z0-9_-]+)/.exec(cookie)?.[1];
    const existing = id ? sessions.get(id) : undefined;
    if (id && existing) return { id, session: existing, created: false };
    const fresh: RpSession = {
      pending: new Map(),
      tokens: undefined,
      exchanges: [],
      lastCode: undefined,
      previousRefreshToken: undefined,
      callbacksRefused: [],
    };
    const newId = randomToken(18);
    sessions.set(newId, fresh);
    return { id: newId, session: fresh, created: true };
  }

  function cookieHeader(id: string): Record<string, string> {
    return { "set-cookie": `${SESSION_COOKIE}=${id}; Path=/; HttpOnly; Secure; SameSite=Lax` };
  }

  async function tokenRequest(
    session: RpSession,
    grant: "authorization_code" | "refresh_token",
    fields: Record<string, string>
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const response = await fetch(`${options.issuer}/oauth2/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: new URLSearchParams({ client_id: options.clientId, ...fields }),
    });
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    session.exchanges.push({
      grant,
      status: response.status,
      ...(typeof body.error === "string" ? { error: body.error } : {}),
    });
    return { status: response.status, body };
  }

  async function storeTokens(session: RpSession, body: Record<string, unknown>, nonce?: string): Promise<void> {
    const idToken = String(body.id_token ?? session.tokens?.idToken ?? "");
    if (body.id_token !== undefined) {
      const { payload } = await jwtVerify(String(body.id_token), jwks, {
        issuer: options.issuer,
        audience: options.clientId,
      });
      if (nonce !== undefined && payload.nonce !== nonce) throw new Error("nonce mismatch");
    }
    session.previousRefreshToken = session.tokens?.refreshToken;
    session.tokens = {
      accessToken: String(body.access_token),
      refreshToken: typeof body.refresh_token === "string" ? body.refresh_token : undefined,
      idToken,
    };
  }

  async function handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { id, session, created } = sessionOf(request);
    const withCookie = created ? cookieHeader(id) : {};

    if (request.method === "GET" && url.pathname === "/") {
      return page(
        "NTScout (RP de test)",
        session.tokens
          ? `<p data-testid="rp-status">Connecté</p><a href="/app">Rapports</a> <a href="/logout">Se déconnecter</a>`
          : `<p data-testid="rp-status">Déconnecté</p><a href="/login">Se connecter avec NTAuth</a>`,
        200,
        withCookie
      );
    }

    if (request.method === "GET" && url.pathname === "/login") {
      // `?offline=0` asks for the same grant without offline_access (no refresh token).
      const requested =
        url.searchParams.get("offline") === "0"
          ? scope
              .split(" ")
              .filter(item => item !== "offline_access")
              .join(" ")
          : scope;
      const pending: PendingAuthorization = { state: randomToken(), nonce: randomToken(), verifier: randomToken(48) };
      session.pending.set(pending.state, pending);
      const authorize = new URL(`${options.issuer}/oauth2/authorize`);
      authorize.search = new URLSearchParams({
        response_type: "code",
        client_id: options.clientId,
        redirect_uri: redirectUri,
        scope: requested,
        resource,
        code_challenge: await s256(pending.verifier),
        code_challenge_method: "S256",
        state: pending.state,
        nonce: pending.nonce,
        ...(url.searchParams.get("organization_id")
          ? { organization_id: String(url.searchParams.get("organization_id")) }
          : {}),
        ...(url.searchParams.get("prompt") ? { prompt: String(url.searchParams.get("prompt")) } : {}),
      }).toString();
      return redirect(authorize.href, withCookie);
    }

    if (request.method === "GET" && url.pathname === "/callback") {
      const state = url.searchParams.get("state");
      // The RP refuses a callback without the state it issued (8.2: `state` absent), and a state
      // already used: the back button cannot make it exchange a second code for one sign-in.
      const pending = state ? session.pending.get(state) : undefined;
      if (!state || !pending) {
        session.callbacksRefused.push(state ? "unknown_state" : "missing_state");
        return page(
          "Retour refusé",
          `<p data-testid="rp-error">${state ? "unknown_state" : "missing_state"}</p>`,
          400,
          withCookie
        );
      }
      session.pending.delete(state);
      const error = url.searchParams.get("error");
      if (error)
        return page("Connexion annulée", `<p data-testid="rp-error">${escapeHtml(error)}</p>`, 200, withCookie);
      if (url.searchParams.get("iss") !== options.issuer) {
        return page("Retour refusé", `<p data-testid="rp-error">issuer_mismatch</p>`, 400, withCookie);
      }
      const code = url.searchParams.get("code") ?? "";
      session.lastCode = { code, verifier: pending.verifier };
      const exchanged = await tokenRequest(session, "authorization_code", {
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: pending.verifier,
      });
      if (exchanged.status !== 200) {
        return page("Échange refusé", `<p data-testid="rp-error">${escapeHtml(String(exchanged.body.error))}</p>`, 400);
      }
      try {
        await storeTokens(session, exchanged.body, pending.nonce);
      } catch {
        return page("Jeton d'identité refusé", `<p data-testid="rp-error">id_token_invalid</p>`, 400);
      }
      return redirect("/app", withCookie);
    }

    if (request.method === "GET" && url.pathname === "/app") {
      if (!session.tokens) return redirect("/", withCookie);
      const reportId = url.searchParams.get("report") ?? "42";
      const response = await fetch(`${options.resourceServer}/reports/${encodeURIComponent(reportId)}`, {
        headers: { authorization: `Bearer ${session.tokens.accessToken}` },
      });
      const decision = response.status === 200 ? "Allow" : "Deny";
      const claims = decodeJwt(session.tokens.accessToken);
      return page(
        "Rapports NTScout",
        `<p data-testid="rp-decision">${decision}</p><p data-testid="rp-status-code">${response.status}</p>` +
          `<p data-testid="rp-organization">${escapeHtml(String(claims.organization_id))}</p>` +
          `<form method="post" action="/refresh"><button>Rafraîchir</button></form><a href="/logout">Se déconnecter</a>`,
        200,
        withCookie
      );
    }

    if (request.method === "POST" && url.pathname === "/refresh") {
      if (!session.tokens) return redirect("/", withCookie);
      if (!session.tokens.refreshToken) {
        return page("Session NTScout expirée", `<p data-testid="rp-error">no_refresh_token</p>`, 400);
      }
      const refreshed = await tokenRequest(session, "refresh_token", {
        grant_type: "refresh_token",
        refresh_token: session.tokens.refreshToken,
      });
      if (refreshed.status !== 200) {
        return page(
          "Session NTScout expirée",
          `<p data-testid="rp-error">${escapeHtml(String(refreshed.body.error))}</p>`,
          400
        );
      }
      await storeTokens(session, refreshed.body);
      return redirect("/app", withCookie);
    }

    if (request.method === "GET" && url.pathname === "/logout") {
      const tokens = session.tokens;
      session.tokens = undefined;
      if (!tokens) return redirect("/", withCookie);
      const state = randomToken();
      session.pending.set(`logout:${state}`, { state, nonce: "", verifier: "" });
      const endSession = new URL(`${options.issuer}/oauth2/end-session`);
      endSession.search = new URLSearchParams({
        id_token_hint: tokens.idToken,
        post_logout_redirect_uri: postLogoutRedirectUri,
        state,
      }).toString();
      return redirect(endSession.href, withCookie);
    }

    if (request.method === "GET" && url.pathname === "/signed-out") {
      const state = url.searchParams.get("state") ?? "";
      const known = session.pending.delete(`logout:${state}`);
      return page("Déconnecté de NTScout", `<p data-testid="rp-signed-out">${known ? "ok" : "unknown_state"}</p>`);
    }

    // Test probes: what the RP saw, without any token.
    if (request.method === "GET" && url.pathname === "/__rp/session") {
      return Response.json({
        signedIn: session.tokens !== undefined,
        hasRefreshToken: session.tokens?.refreshToken !== undefined,
        claims: session.tokens ? decodeJwt(session.tokens.accessToken) : null,
        idClaims: session.tokens?.idToken ? decodeJwt(session.tokens.idToken) : null,
        exchanges: session.exchanges,
        callbacksRefused: session.callbacksRefused,
      });
    }
    if (request.method === "POST" && url.pathname === "/__rp/replay-code") {
      if (!session.lastCode) return Response.json({ error: "no_code" }, { status: 409 });
      const replay = await tokenRequest(session, "authorization_code", {
        grant_type: "authorization_code",
        code: session.lastCode.code,
        redirect_uri: redirectUri,
        code_verifier: session.lastCode.verifier,
      });
      return Response.json({ status: replay.status, error: replay.body.error ?? null });
    }
    if (request.method === "POST" && url.pathname === "/__rp/replay-refresh") {
      if (!session.previousRefreshToken) return Response.json({ error: "no_rotated_token" }, { status: 409 });
      const replay = await tokenRequest(session, "refresh_token", {
        grant_type: "refresh_token",
        refresh_token: session.previousRefreshToken,
      });
      return Response.json({ status: replay.status, error: replay.body.error ?? null });
    }

    return new Response("Not found", { status: 404 });
  }

  return { handle, redirectUri, postLogoutRedirectUri };
}
