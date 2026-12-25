// Component test support: every fetch goes to the in-memory API adapter (tests/support/fake-api.ts),
// the same one the browser tests serve on port 58280.
import { vi } from "vitest";
import { createFakeApi, type FakeApiOptions } from "../support/fake-api";

export function useFakeFetch(options: FakeApiOptions = {}) {
  const fake = createFakeApi(options);
  const calls: { method: string; path: string; body: unknown }[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const base = window.location.origin;
    const request =
      input instanceof Request
        ? new Request(new URL(input.url, base), input)
        : new Request(new URL(String(input), base), init);
    const text = request.method === "GET" || request.method === "HEAD" ? "" : await request.clone().text();
    calls.push({
      method: request.method,
      path: new URL(request.url).pathname,
      body: text ? (JSON.parse(text) as unknown) : undefined,
    });
    return fake.handle(request);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fake, calls, fetchMock, restore: () => vi.unstubAllGlobals() };
}

/** Waits for pending promises and Vue updates. */
export async function flush(rounds = 5): Promise<void> {
  await new Promise(resolve => setTimeout(resolve, 0));
  if (rounds > 1) await flush(rounds - 1);
}

/** Runs a composable inside the Nuxt app context; it runs synchronously for these composables. */
export function inNuxt<T>(composable: () => T): T {
  // runWithContext is typed `T | Promise<T>` because of async callbacks; ours are synchronous.
  return useNuxtApp().runWithContext(composable) as T;
}
