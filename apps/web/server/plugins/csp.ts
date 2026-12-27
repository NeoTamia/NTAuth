// Content-Security-Policy with a fresh nonce per rendered page (SEC-30): no unsafe-inline scripts,
// no unsafe-eval, no framing. The browser only talks to its own origin (the API is proxied).
// Production only: the Vite dev server injects its own client and HMR socket.
export default defineNitroPlugin(nitroApp => {
  if (import.meta.dev) return;

  nitroApp.hooks.hook("render:html", (html, { event }) => {
    const nonce = crypto.randomUUID();
    const withNonce = (chunk: string) => chunk.replaceAll("<script", `<script nonce="${nonce}"`);
    html.head = html.head.map(withNonce);
    html.bodyPrepend = html.bodyPrepend.map(withNonce);
    html.body = html.body.map(withNonce);
    html.bodyAppend = html.bodyAppend.map(withNonce);

    setResponseHeader(
      event,
      "Content-Security-Policy",
      [
        "default-src 'self'",
        `script-src 'self' 'nonce-${nonce}'`,
        // Vue style bindings and Nuxt's inlined component styles.
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
      ].join("; ")
    );
  });
});
