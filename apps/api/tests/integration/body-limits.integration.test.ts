// V2-NV1 and V2-08 (audit v2): request bodies are bounded before the rate limiter buffers them, and a
// padded body cannot leave the bucket of the subject it carries.
// oxlint-disable eslint/no-await-in-loop -- requests run one after another on purpose: counting is what these tests check.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { schema } from "@neotamia/ntauth-database";
import { MAX_REQUEST_BODY_BYTES } from "@/http/body-limits";
import type { Runtime } from "@/runtime";
import { TEST_ORIGIN } from "../support/env";
import { createTestRuntime, createUserWithPassword } from "../support/runtime";

let runtime: Runtime;
let peer = "192.0.2.50";
let port = 0;

beforeAll(async () => {
  runtime = await createTestRuntime({ overrides: { peerAddress: () => peer } });
  const { promise, resolve } = Promise.withResolvers<void>();
  runtime.app.listen({ hostname: "127.0.0.1", port: 0 }, () => resolve());
  await promise;
  port = runtime.app.server?.port as number;
});

afterAll(async () => {
  await runtime.app.stop();
  await runtime.close();
});

const jobCount = async () => (await runtime.connection.db.select({ id: schema.jobs.id }).from(schema.jobs)).length;

/** Raw HTTP/1.1 exchange, so the body can be chunked (no Content-Length) like an attacker's. */
async function raw(
  path: string,
  body: string,
  options: { chunked: boolean }
): Promise<{ status: number; headers: string; body: string }> {
  const { promise, resolve } = Promise.withResolvers<string>();
  let buffer = "";
  const socket = await Bun.connect({
    hostname: "127.0.0.1",
    port,
    socket: {
      data: (_socket, chunk) => {
        buffer += new TextDecoder().decode(chunk);
      },
      close: () => resolve(buffer),
      error: () => resolve(buffer),
    },
  });
  const head =
    `POST ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: ${TEST_ORIGIN}\r\nContent-Type: application/json\r\n` +
    (options.chunked ? "Transfer-Encoding: chunked\r\n" : `Content-Length: ${Buffer.byteLength(body)}\r\n`) +
    "Connection: close\r\n\r\n";
  socket.write(head);
  if (options.chunked) {
    for (let offset = 0; offset < body.length; offset += 64 * 1024) {
      const part = body.slice(offset, offset + 64 * 1024);
      socket.write(`${Buffer.byteLength(part).toString(16)}\r\n${part}\r\n`);
    }
    socket.write("0\r\n\r\n");
  } else socket.write(body);
  const response = await promise;
  return {
    status: Number(/^HTTP\/1\.1 (\d{3})/.exec(response)?.[1]),
    headers: response.slice(0, response.indexOf("\r\n\r\n")).toLowerCase(),
    body: response.slice(response.indexOf("\r\n\r\n") + 4),
  };
}

const padded = (email: string, bytes: number) => `{"email":${JSON.stringify(email)}${" ".repeat(bytes)}}`;

describe("V2-NV1 body limits", () => {
  test("SEC-09 V2-NV1 a chunked body of 2 MiB is cut at the route limit, under the server ceiling", async () => {
    peer = "192.0.2.51";
    const user = await createUserWithPassword(runtime, { email: "v2-nv1-huge@example.test" });
    const before = await jobCount();
    const response = await raw("/api/v1/password/forgot", padded(user.email, 2 * 1024 * 1024), { chunked: true });
    // 413 either way: from the route limit, or from Bun's ceiling when the cut comes first.
    expect(response.status).toBe(413);
    expect(await jobCount()).toBe(before);
    // Bun's own ceiling (413 for any read past it) is part of the app's serve options.
    const config = (runtime.app as unknown as { "~config": { serve?: { maxRequestBodySize?: number } } })["~config"];
    expect(config.serve?.maxRequestBodySize).toBe(MAX_REQUEST_BODY_BYTES);
  });

  test("SEC-09 V2-NV1 a chunked body above the route limit is refused without being processed", async () => {
    peer = "192.0.2.52";
    const user = await createUserWithPassword(runtime, { email: "v2-nv1-chunked@example.test" });
    const before = await jobCount();
    const response = await raw("/api/v1/password/forgot", padded(user.email, 200 * 1024), { chunked: true });
    expect(response.status).toBe(413);
    expect(response.headers).toMatch(/^content-type: application\/problem\+json/m);
    expect(JSON.parse(response.body)).toMatchObject({
      type: "payload-too-large",
      code: "PAYLOAD_TOO_LARGE",
      title: "Payload too large",
      status: 413,
    });
    expect(await jobCount()).toBe(before);
  });

  test("SEC-09 V2-NV1 routes keep their own limit, policy documents a larger one", async () => {
    peer = "192.0.2.53";
    const tooLarge = async (path: string, bytes: number) => {
      const response = await raw(path, `{"name":"${"x".repeat(bytes)}"}`, { chunked: false });
      return response.status === 413 && response.body.includes('"code":"PAYLOAD_TOO_LARGE"');
    };
    expect(await tooLarge("/api/v1/me", 100 * 1024)).toBe(true);
    expect(await tooLarge("/api/v1/policies/validate", 100 * 1024)).toBe(false);
    expect(await tooLarge("/api/v1/policies/validate", 300 * 1024)).toBe(true);
  });
});

describe("V2-08 padded bodies", () => {
  test("SEC-25 V2-08 a body above 16 KiB never reaches password/forgot, from any IP", async () => {
    const user = await createUserWithPassword(runtime, { email: "v2-08-padded@example.test" });
    const before = await jobCount();
    for (const address of ["192.0.2.61", "192.0.2.62", "192.0.2.63"]) {
      peer = address;
      for (const chunked of [false, true]) {
        const response = await raw("/api/v1/password/forgot", padded(user.email, 17 * 1024), { chunked });
        expect(response.status).toBe(413);
      }
    }
    expect(await jobCount()).toBe(before);
    // The plain body is still limited per email: 5 emails in all.
    peer = "192.0.2.64";
    const statuses: number[] = [];
    for (let index = 0; index < 6; index += 1) {
      statuses.push(
        (await raw("/api/v1/password/forgot", JSON.stringify({ email: user.email }), { chunked: false })).status
      );
    }
    expect(statuses).toEqual([204, 204, 204, 204, 204, 429]);
    expect((await jobCount()) - before).toBe(5);
  });
});
