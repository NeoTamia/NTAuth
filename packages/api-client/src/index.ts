import { treaty } from "@elysia/eden";
import type { App } from "@neotamia/ntauth-api";

export type { App };
export type ApiClient = ReturnType<typeof treaty<App>>;

// Typed Eden client. `App` comes from the declarations the API build writes (apps/api/dist/index.d.ts),
// so consumers need no path alias into the API sources. Eden lives here rather than in each app: an
// app that also declares the Vue compiler's TypeScript 6 would install a second Elysia whose types
// no longer match the API's.
const ISO_DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/;

// Eden's own parseDate turns every string that looks like a date into a Date, free text included (an
// organization named "2026-12-25" would arrive as a Date). Only DateTimeSchema fields, which are all
// named `...At` (createdAt, expiresAt) or `...Until` (elevatedUntil, lockedUntil), are revived.
function reviveTimestamps(key: string, value: unknown) {
  return typeof value === "string" && (key.endsWith("At") || key.endsWith("Until")) && ISO_DATE_TIME.test(value)
    ? new Date(value)
    : value;
}

export function createApiClient(baseURL: string, options: { headers?: Record<string, string> } = {}): ApiClient {
  // Same-origin credentials: the session cookie is sent, never to another origin.
  return treaty<App>(baseURL, {
    headers: options.headers ?? {},
    fetch: { credentials: "same-origin" },
    parseDate: false,
    // Eden returns what onResponse gives as `data`, even on an error: only successful JSON bodies are
    // parsed here; returning nothing lets Eden handle errors and other content types.
    async onResponse(response) {
      if (!response.ok || response.headers.get("content-type")?.split(";")[0] !== "application/json") return;
      const text = await response.text();
      return text ? JSON.parse(text, reviveTimestamps) : undefined;
    },
  });
}

// Returns the success body, or throws the EdenFetchError that carries the status and problem document.
export async function unwrap<T>(request: Promise<{ data: T; error: null } | { data: null; error: unknown }>) {
  const { data, error } = await request;
  if (error) throw error;
  return data as T;
}
