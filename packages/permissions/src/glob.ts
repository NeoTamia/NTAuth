/**
 * Full-match glob for `StringLike` (SEC-05): `*` matches any sequence (empty included), `?` exactly
 * one Unicode code point, every other character itself. Iterative two-index matcher with a single
 * backtrack point: O(pattern x value) in the worst case, no RegExp built from policy data, so a
 * hostile pattern such as `*a*a*a*b` cannot trigger catastrophic backtracking.
 */
export function matchesGlob(pattern: string, value: string): boolean {
  const p = Array.from(pattern);
  const v = Array.from(value);
  let pi = 0;
  let vi = 0;
  // Position of the last `*` seen in the pattern and the value index it currently absorbs up to.
  let star = -1;
  let starValue = 0;
  while (vi < v.length) {
    const token = p[pi];
    if (token !== undefined && token !== "*" && (token === "?" || token === v[vi])) {
      pi += 1;
      vi += 1;
    } else if (token === "*") {
      star = pi;
      starValue = vi;
      pi += 1;
    } else if (star !== -1) {
      // Let the last `*` absorb one more character and retry the rest of the pattern after it.
      pi = star + 1;
      starValue += 1;
      vi = starValue;
    } else {
      return false;
    }
  }
  while (p[pi] === "*") pi += 1;
  return pi === p.length;
}
