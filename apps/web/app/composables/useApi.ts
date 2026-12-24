import { createApiClient } from "@neotamia/ntauth-api-client";

export function useApi() {
  const config = useRuntimeConfig();
  return createApiClient(import.meta.server ? config.apiBaseUrl : config.public.apiBaseUrl);
}
