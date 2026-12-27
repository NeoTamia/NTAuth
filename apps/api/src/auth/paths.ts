// SEC-17: the Better Auth endpoints NTAuth exposes besides OAuth. Every other path under /api/auth
// answers 404, because Better Auth options such as `disableSignUp` keep their routes mounted (S0).
export interface AuthPathRule {
  method: "GET" | "POST";
  path: string;
}

export const CORE_AUTH_PATHS: readonly AuthPathRule[] = Object.freeze([
  { method: "POST", path: "/sign-in/email" },
  { method: "POST", path: "/sign-out" },
  { method: "GET", path: "/get-session" },
  { method: "GET", path: "/list-sessions" },
  { method: "POST", path: "/revoke-session" },
  { method: "POST", path: "/revoke-other-sessions" },
  { method: "POST", path: "/revoke-sessions" },
]);

export function createAuthPathMatcher(rules: readonly AuthPathRule[]): (method: string, path: string) => boolean {
  const allowed = new Set(rules.map(rule => `${rule.method} ${rule.path}`));
  // HEAD and OPTIONS reach Better Auth only for paths that also accept GET.
  return (method, path) =>
    allowed.has(`${method} ${path}`) || ((method === "HEAD" || method === "OPTIONS") && allowed.has(`GET ${path}`));
}
