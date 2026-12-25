// Starts the test resource server: `RESOURCE_SERVER_PORT` (default 58190) on 127.0.0.1, verifying
// tokens of the NTAuth instance at `NTAUTH_BASE_URL` (its issuer defaults to `<origin>/api/auth`).
import { createResourceServer } from "./app";

const baseUrl = process.env.NTAUTH_BASE_URL;
if (!baseUrl) throw new Error("NTAUTH_BASE_URL is required");
const port = Number(process.env.RESOURCE_SERVER_PORT ?? 58190);

createResourceServer({
  baseUrl,
  ...(process.env.NTAUTH_ISSUER ? { issuer: process.env.NTAUTH_ISSUER } : {}),
  ...(process.env.NTSCOUT_ENVIRONMENT ? { environment: process.env.NTSCOUT_ENVIRONMENT } : {}),
}).listen({ hostname: "127.0.0.1", port });

console.info(`resource server listening on http://127.0.0.1:${port}`);
