import type { ApiProblem } from "@neotamia/ntauth-contracts";

/** Anything that answers a Request: an Elysia app (`app.handle`) or a real fetch wrapper. */
export interface RequestHandler {
  handle(request: Request): Response | Promise<Response>;
}

export interface TestRequestOptions {
  method?: string;
  json?: unknown;
  body?: BodyInit;
  headers?: Record<string, string>;
  /** Origin header sent with mutations; `null` omits it. Defaults to the client origin. */
  origin?: string | null;
}

export interface TestResponse<T = unknown> {
  status: number;
  headers: Headers;
  body: T;
  text: string;
  problem: ApiProblem | undefined;
}

/**
 * HTTP client for integration tests: keeps cookies across calls like a browser, sends the
 * trusted Origin on mutations (SEC-07) and decodes JSON and RFC 9457 problems.
 */
export function createTestHttpClient(handler: RequestHandler, options: { baseUrl: string; origin?: string }) {
  const cookies = new Map<string, string>();
  const origin = options.origin ?? new URL(options.baseUrl).origin;

  function storeCookies(headers: Headers): void {
    for (const header of headers.getSetCookie()) {
      const [pair, ...attributes] = header.split(";");
      const separator = pair?.indexOf("=") ?? -1;
      if (!pair || separator < 1) continue;
      const name = pair.slice(0, separator).trim();
      const value = pair.slice(separator + 1).trim();
      const expired = attributes.some(attribute => /^\s*max-age=0\s*$/i.test(attribute)) || value === "";
      if (expired) cookies.delete(name);
      else cookies.set(name, value);
    }
  }

  async function request<T = unknown>(path: string, init: TestRequestOptions = {}): Promise<TestResponse<T>> {
    const method = init.method ?? (init.json === undefined && init.body === undefined ? "GET" : "POST");
    const headers = new Headers(init.headers);
    if (cookies.size > 0 && !headers.has("cookie")) {
      headers.set("cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
    }
    const sendOrigin = init.origin === undefined ? origin : init.origin;
    if (sendOrigin && !headers.has("origin") && !["GET", "HEAD", "OPTIONS"].includes(method)) {
      headers.set("origin", sendOrigin);
    }
    let body = init.body;
    if (init.json !== undefined) {
      body = JSON.stringify(init.json);
      if (!headers.has("content-type")) headers.set("content-type", "application/json");
    }
    const response = await handler.handle(new Request(new URL(path, options.baseUrl), { method, headers, body }));
    storeCookies(response.headers);
    const text = await response.text();
    const contentType = response.headers.get("content-type") ?? "";
    let parsed: unknown = text;
    if (/json/.test(contentType) && text) parsed = JSON.parse(text);
    const problem = contentType.startsWith("application/problem+json") ? (parsed as ApiProblem) : undefined;
    return { status: response.status, headers: response.headers, body: parsed as T, text, problem };
  }

  return {
    request,
    get: <T = unknown>(path: string, init: Omit<TestRequestOptions, "method"> = {}) =>
      request<T>(path, { ...init, method: "GET" }),
    post: <T = unknown>(path: string, json?: unknown, init: Omit<TestRequestOptions, "method" | "json"> = {}) =>
      request<T>(path, { ...init, method: "POST", json }),
    patch: <T = unknown>(path: string, json?: unknown, init: Omit<TestRequestOptions, "method" | "json"> = {}) =>
      request<T>(path, { ...init, method: "PATCH", json }),
    delete: <T = unknown>(path: string, init: Omit<TestRequestOptions, "method"> = {}) =>
      request<T>(path, { ...init, method: "DELETE" }),
    cookies,
    clearCookies: () => cookies.clear(),
  };
}

export type TestHttpClient = ReturnType<typeof createTestHttpClient>;
