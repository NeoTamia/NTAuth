const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMBER = /^\d+$/;
// Better Auth IDs and other opaque values: long mixed alphanumeric segments.
const OPAQUE = /^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{16,}$/;

/**
 * Turns a request path into a bounded metric label: IDs become `:id`, so a label never carries a
 * user identifier and the series count stays bounded. Query strings are always dropped.
 */
export function normalizeRoute(path: string): string {
  const pathname = path.split("?")[0]?.split("#")[0] ?? "/";
  const segments = pathname.split("/").map(segment => {
    if (segment === "") return segment;
    if (UUID.test(segment) || NUMBER.test(segment) || OPAQUE.test(segment) || segment.length > 64) return ":id";
    return segment;
  });
  const route = segments.join("/");
  return route === "" ? "/" : route;
}
