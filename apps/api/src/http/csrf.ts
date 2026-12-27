// SEC-07: one check for every cookie-authenticated mutation under /api/v1. Origin first (403), then
// a JSON content type (415). Better Auth keeps its own origin check under /api/auth.
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export type CsrfVerdict = "allowed" | "CSRF_REJECTED" | "UNSUPPORTED_MEDIA_TYPE";

export function checkCsrf(request: Request, pathname: string, trustedOrigins: ReadonlySet<string>): CsrfVerdict {
  if (SAFE_METHODS.has(request.method) || !(pathname === "/api/v1" || pathname.startsWith("/api/v1/")))
    return "allowed";
  const origin = request.headers.get("origin");
  if (!origin || !trustedOrigins.has(origin)) return "CSRF_REJECTED";
  const contentType = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (contentType === "application/json") return "allowed";
  // DELETE carries no body: tolerated without a content type.
  const length = request.headers.get("content-length");
  if (request.method === "DELETE" && !contentType && (length === null || length === "0")) return "allowed";
  return "UNSUPPORTED_MEDIA_TYPE";
}
