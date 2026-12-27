// Per-request state shared by the hooks (SEC-06): a server-generated request ID, the client IP and
// the start time. Keyed by the Request object, so no client header can choose or override it.
export interface Clock {
  now(): Date;
}

export const systemClock: Clock = { now: () => new Date() };

export interface RequestContext {
  requestId: string;
  startedAt: number;
  ip: string;
}

const contexts = new WeakMap<Request, RequestContext>();

export function beginRequest(request: Request, ip: string): RequestContext {
  const context = { requestId: crypto.randomUUID(), startedAt: performance.now(), ip };
  contexts.set(request, context);
  return context;
}

export function requestContext(request: Request): RequestContext | undefined {
  return contexts.get(request);
}

/**
 * Request ID of the current request. Requests created internally (Better Auth sub-requests,
 * tests calling handlers directly) get a fresh ID instead of none: an audit row always has one.
 */
export function requestIdOf(request: Request): string {
  const existing = contexts.get(request);
  if (existing) return existing.requestId;
  return beginRequest(request, "unknown").requestId;
}
