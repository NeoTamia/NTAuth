// Request body limits (V2-NV1, V2-08). Bun refuses a body above MAX_REQUEST_BODY_BYTES with 413
// before the API sees it, chunked or not. Below that, each route gets a smaller limit, checked in
// the request hook before the rate limiter reads a body: from Content-Length when present, otherwise
// by reading a clone up to the limit. Policy documents are the largest bodies (64 KiB canonical,
// POLICY_LIMITS.documentBytes, more once pretty-printed); rate-limit rules that read their subject
// from the body lower the limit further (`RateLimitRule.maxBodyBytes`).

/** Server-wide ceiling (`Bun.serve` `maxRequestBodySize`); the reverse proxy uses the same. */
export const MAX_REQUEST_BODY_BYTES = 1024 * 1024;
const DEFAULT_BODY_BYTES = 64 * 1024;
const POLICY_BODY_BYTES = 256 * 1024;
const POLICY_PATHS =
  /^\/api\/v1\/(?:organizations\/[^/]+\/policies|policies\/validate|policies\/[^/]+(?:\/versions)?)$/;

export function routeBodyLimit(pathname: string): number {
  return POLICY_PATHS.test(pathname) ? POLICY_BODY_BYTES : DEFAULT_BODY_BYTES;
}

/** True when the body is larger than `limit` bytes. Reads at most `limit` + one chunk of a clone. */
export async function exceedsBodyLimit(request: Request, limit: number): Promise<boolean> {
  if (request.body === null) return false;
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    return !Number.isSafeInteger(length) || length > limit;
  }
  const reader = (request.clone().body as ReadableStream<Uint8Array>).getReader();
  let total = 0;
  try {
    for (;;) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- a stream is read chunk after chunk.
      const { done, value } = await reader.read();
      if (done) return false;
      total += value.byteLength;
      if (total > limit) return true;
    }
  } finally {
    // Not awaited: cancelling one branch of a tee settles only once the other branch is cancelled.
    reader.cancel().catch(() => undefined);
  }
}
