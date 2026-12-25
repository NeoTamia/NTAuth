// One origin for the browser (spec 2.6): /api/** and /.well-known/** go to the API. In production
// the reverse proxy routes them before Nuxt; this middleware serves development, Compose and E2E.
export default defineEventHandler(event => {
  const path = event.path;
  if (!path.startsWith("/api/") && !path.startsWith("/.well-known/")) return;
  const target = new URL(path, useRuntimeConfig(event).apiBaseUrl);
  // The API trusts X-Forwarded-For only from TRUSTED_PROXY_CIDRS (SEC-32).
  const ip = getRequestIP(event, { xForwardedFor: false });
  return proxyRequest(event, target.href, {
    headers: ip ? { "x-forwarded-for": ip } : {},
    // OAuth answers with redirects (authorize, consent, end-session): the browser must follow them
    // itself, to NTAuth pages or to the client, never this server on its behalf.
    fetchOptions: { redirect: "manual" },
  });
});
