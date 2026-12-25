/**
 * `If-None-Match` against a strong ETag (RFC 9110 13.1.2, weak comparison as the method is GET):
 * a list of validators, strong or weak (`W/`), or `*`.
 */
export function matchesIfNoneMatch(header: string | null, etag: string): boolean {
  if (!header) return false;
  const target = etag.replace(/^W\//, "");
  return header
    .split(",")
    .map(candidate => candidate.trim())
    .some(candidate => candidate === "*" || candidate.replace(/^W\//, "") === target);
}
