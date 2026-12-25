// V2-NV1 (audit v2): the Nitro proxy in front of the API (development, Compose, E2E) never holds an
// unbounded body. A declared length above 1 MiB stops here; a chunked body is streamed to the API,
// whose limits answer.
import { expect, test } from "@playwright/test";

const json = (bytes: number) => `{"email":"nobody@e2e.test"${" ".repeat(bytes)}}`;
// `nuxi dev` (E2E_WEB_DEV, the Nook stack) puts its own proxy in front of the Nitro worker: when a
// refusal comes before the body ends, that proxy (or Caddy behind it) answers 502 or 503 instead.
// The body is refused either way; the production build answers the refusal itself.
const refusedEarly = (status: number) => (process.env.E2E_WEB_DEV ? [status, 502, 503] : [status]);

test.describe("V2-NV1 body limits through Nitro", () => {
  test("a declared body above 1 MiB is refused by the proxy, a smaller one reaches the API limits", async ({
    request,
    baseURL,
  }) => {
    const headers = { origin: baseURL as string, "content-type": "application/json" };
    const huge = await request.post("/api/v1/password/forgot", { headers, data: json(2 * 1024 * 1024) });
    expect(refusedEarly(413)).toContain(huge.status());
    const padded = await request.post("/api/v1/password/forgot", { headers, data: json(32 * 1024) });
    expect(padded.status()).toBe(400);
    expect(await padded.json()).toMatchObject({ code: "PARSE_ERROR", detail: "Request body too large" });
  });

  test("a chunked body is streamed, not buffered: the API cuts it at its route limit", async ({ baseURL }) => {
    const chunk = new TextEncoder().encode(" ".repeat(64 * 1024));
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"email":"nobody@e2e.test"'));
      },
      pull(controller) {
        // 4 MiB at most: far above every limit, the request must end long before.
        if (sent >= 4 * 1024 * 1024) return controller.close();
        sent += chunk.byteLength;
        controller.enqueue(chunk);
      },
    });
    const response = await fetch(`${baseURL}/api/v1/password/forgot`, {
      method: "POST",
      headers: { origin: baseURL as string, "content-type": "application/json" },
      body,
      // Node streams a request body only in half-duplex mode.
      ...({ duplex: "half" } as object),
    });
    expect([...refusedEarly(400), 413]).toContain(response.status);
  });
});
