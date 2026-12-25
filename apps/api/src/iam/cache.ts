// Owned by lot L3: effective-policy cache with Redis generations and the IamInvalidation
// implementation. Until then there is no cache, so there is nothing to invalidate.
import type { IamInvalidation } from "@neotamia/ntauth-database/repositories/iam";
import type { RedisClient } from "bun";

export function createIamInvalidation(_redis: RedisClient): IamInvalidation {
  return {
    async invalidate() {},
  };
}
