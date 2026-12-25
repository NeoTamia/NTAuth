// Starts the test relying party on HTTPS (redirect URIs must be https, SEC-34), with a throwaway
// self-signed certificate made at startup by openssl. Environment:
//   NTAUTH_ISSUER     issuer of the NTAuth instance (`<origin>/api/auth`), required
//   RESOURCE_SERVER   test resource server base URL, default http://127.0.0.1:58190
//   RP_HOST           host name of the RP, default ntscout-rp.localhost (resolves to loopback)
//   RP_PORT           default 58143
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRelyingParty } from "./app";

const issuer = process.env.NTAUTH_ISSUER;
if (!issuer) throw new Error("NTAUTH_ISSUER is required");
const host = process.env.RP_HOST ?? "ntscout-rp.localhost";
const port = Number(process.env.RP_PORT ?? 58143);

const directory = mkdtempSync(join(tmpdir(), "ntscout-rp-"));
const keyPath = join(directory, "key.pem");
const certPath = join(directory, "cert.pem");
const openssl = Bun.spawnSync([
  "openssl",
  "req",
  "-x509",
  "-newkey",
  "ec",
  "-pkeyopt",
  "ec_paramgen_curve:P-256",
  "-nodes",
  "-days",
  "1",
  "-subj",
  `/CN=${host}`,
  "-addext",
  `subjectAltName=DNS:${host}`,
  "-keyout",
  keyPath,
  "-out",
  certPath,
]);
if (openssl.exitCode !== 0) throw new Error("openssl could not create the test certificate");
const tls = { key: await Bun.file(keyPath).text(), cert: await Bun.file(certPath).text() };
rmSync(directory, { recursive: true, force: true });

const rp = createRelyingParty({
  issuer,
  clientId: process.env.NTSCOUT_CLIENT_ID ?? "ntscout",
  origin: `https://${host}:${port}`,
  resourceServer: process.env.RESOURCE_SERVER ?? "http://127.0.0.1:58190",
});

Bun.serve({ hostname: "127.0.0.1", port, tls, fetch: request => rp.handle(request) });
console.info(`NTScout test RP listening on https://${host}:${port}`);
