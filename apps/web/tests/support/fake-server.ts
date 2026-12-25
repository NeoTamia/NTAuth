// Serves the in-memory API adapter for the browser tests (apps/web/playwright.config.ts). Listens on
// 127.0.0.1 only; FAKE_API_PORT defaults to 58280.
import { createFakeApi } from "./fake-api";

const port = Number(process.env.FAKE_API_PORT ?? 58280);
const api = createFakeApi();

Bun.serve({
  hostname: "127.0.0.1",
  port,
  fetch: (request: Request) =>
    new URL(request.url).pathname === "/ready" ? Response.json({ status: "ok" }) : api.handle(request),
});

console.info(JSON.stringify({ event: "fake_api.listening", port }));
