// One origin for the browser (spec 2.6): /api/** and /.well-known/** go to the API. In production
// the reverse proxy routes them before Nuxt; this middleware serves development, Compose and E2E.
//
// Bodies (V2-NV1): h3 buffers a proxied body whole. A declared length above the API ceiling is
// refused here (413); a body without a length (chunked) is streamed instead, so the API's own
// limits (1 MiB, less per route) apply without this server holding it.
const MAX_REQUEST_BODY_BYTES = 1024 * 1024;

export default defineEventHandler(event => {
  const path = event.path;
  if (!path.startsWith("/api/") && !path.startsWith("/.well-known/")) return;
  const declared = getRequestHeader(event, "content-length");
  if (declared !== undefined && !(Number(declared) <= MAX_REQUEST_BODY_BYTES)) {
    throw createError({ statusCode: 413, statusMessage: "Payload Too Large" });
  }
  const target = new URL(path, useRuntimeConfig(event).apiBaseUrl);
  // The API trusts X-Forwarded-For only from TRUSTED_PROXY_CIDRS (SEC-32).
  const ip = getRequestIP(event, { xForwardedFor: false });
  return proxyRequest(event, target.href, {
    headers: ip ? { "x-forwarded-for": ip } : {},
    streamRequest: declared === undefined,
    // OAuth answers with redirects (authorize, consent, end-session): the browser must follow them
    // itself, to NTAuth pages or to the client, never this server on its behalf.
    fetchOptions: { redirect: "manual" },
  });
});
