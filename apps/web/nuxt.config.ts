import tailwindcss from "@tailwindcss/vite";

// Frozen by the socle except `routeRules` (lot L6, reviewed by the integrator).
export default defineNuxtConfig({
  compatibilityDate: "2026-08-23",
  css: ["~/assets/css/main.css"],
  devtools: { enabled: false },
  nitro: { preset: "bun" },
  app: { head: { htmlAttrs: { lang: "fr" }, title: "NTAuth" } },
  runtimeConfig: {
    // Internal API URL for server-side rendering and the /api and /.well-known proxy.
    apiBaseUrl: process.env.NUXT_API_BASE_URL ?? "http://127.0.0.1:58080",
    public: {
      // Public origin, the issuer's origin (AUTH_BASE_URL without /api/auth).
      origin: process.env.NUXT_PUBLIC_ORIGIN ?? "http://localhost:3000",
    },
  },
  routeRules: {
    "/**": {
      headers: {
        "Cross-Origin-Opener-Policy": "same-origin",
        "Permissions-Policy": "camera=(), geolocation=(), microphone=(), payment=()",
        // Several pages carry a token in the URL fragment: never send a referrer (SEC-30).
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
      },
    },
  },
  // Type checking runs in `bun run typecheck` (bun check + @vue/content-mapper): Nuxt's built-in
  // checker uses vue-tsc, which cannot run on TypeScript 7.
  typescript: { strict: true, typeCheck: false },
  vite: { plugins: [tailwindcss()] },
});
