// Starts the test resource server: `RESOURCE_SERVER_PORT` (default 58190) on 127.0.0.1, verifying
// tokens of the NTAuth instance at `NTAUTH_BASE_URL` (its issuer defaults to `<origin>/api/auth`).
import { createResourceServer } from "./app";

const baseUrl = process.env.NTAUTH_BASE_URL;
if (!baseUrl) throw new Error("NTAUTH_BASE_URL is required");
// Behind Nook (`nook run --name reports.ntauth -- ...`), HOST and PORT come from Nook.
const port = Number(process.env.PORT ?? process.env.RESOURCE_SERVER_PORT ?? 58190);
const hostname = process.env.NOOK_URL ? (process.env.HOST ?? "127.0.0.1") : "127.0.0.1";

createResourceServer({
  baseUrl,
  ...(process.env.NTAUTH_ISSUER ? { issuer: process.env.NTAUTH_ISSUER } : {}),
  ...(process.env.NTSCOUT_ENVIRONMENT ? { environment: process.env.NTSCOUT_ENVIRONMENT } : {}),
}).listen({ hostname, port });

console.info(`resource server listening on http://${hostname}:${port}`);
