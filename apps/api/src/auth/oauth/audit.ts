// OAuth audit events (P7 step 12, SEC-06, SEC-27). Protocol endpoints run inside Better Auth, outside
// any NTAuth transaction, so their events are written right after the outcome is known; a failed
// write is logged, never turned into a protocol error. The request ID is always the server one.
import { recordAudit, type AuditEventInput, type AuditAction } from "@neotamia/ntauth-database";
import { tryGetCurrentAuthEndpointContext } from "@better-auth/core/context";
import { requestIdOf } from "../../http/request-context";
import type { OAuthRuntime } from "./context";

/** Server request ID of the HTTP request Better Auth is serving, or a fresh one for internal calls. */
export function currentRequestId(request?: Request): string {
  if (request) return requestIdOf(request);
  const endpoint = tryGetCurrentAuthEndpointContext();
  return endpoint?.request ? requestIdOf(endpoint.request) : crypto.randomUUID();
}

export async function recordOAuthEvent<A extends AuditAction>(
  runtime: Pick<OAuthRuntime, "db" | "logger">,
  event: Omit<AuditEventInput<A>, "requestId"> & { requestId?: string; request?: Request }
): Promise<void> {
  const { request, requestId, ...rest } = event;
  try {
    await recordAudit(runtime.db, { ...rest, requestId: requestId ?? currentRequestId(request) } as AuditEventInput<A>);
  } catch (error) {
    runtime.logger.error("oauth.audit_failed", {
      action: event.action,
      errorType: error instanceof Error ? error.name : "UnknownError",
    });
  }
}
