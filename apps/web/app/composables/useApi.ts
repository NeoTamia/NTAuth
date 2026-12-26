// Single client of the API for every page (spec 5.1): the typed Eden client of
// packages/api-client plus `call`, which applies the global error behaviours.
import { createApiClient } from "@neotamia/ntauth-api-client";
import { ApiError, toApiError } from "~/lib/api-error";
import type { ApiResult } from "~/lib/api/contract";

export function apiBaseUrl(): string {
  const config = useRuntimeConfig();
  return import.meta.server ? config.apiBaseUrl : window.location.origin;
}

export function useApi() {
  const route = useRoute();
  const stepUp = useStepUp();
  const headers = import.meta.server ? useRequestHeaders(["cookie"]) : {};
  const api = createApiClient(apiBaseUrl(), { headers });
  // The real Eden types of the API's `App`: a route that drifts from a page is a type error.
  const v1 = api.api.v1;

  /**
   * Runs one API call. 401 sends to the sign-in page, 428 to MFA enrollment, 403 MFA_CHALLENGE_REQUIRED
   * opens the step-up dialog and replays the call once. Every failure is thrown as an ApiError.
   */
  async function call<T>(request: () => Promise<ApiResult<T>>, replayed = false): Promise<T> {
    let result: ApiResult<T>;
    try {
      result = await request();
    } catch {
      throw new ApiError({ status: 0, code: "NETWORK_ERROR" });
    }
    if (!result.error) return result.data as T;
    // Eden reports a fetch that never got a response as status 503 without `response`.
    if (!result.response) throw new ApiError({ status: 0, code: "NETWORK_ERROR" });
    const error = toApiError(result.response.status, result.error.value, result.response.headers);
    const back = encodeURIComponent(route.fullPath);
    if (error.code === "AUTHENTICATION_REQUIRED") await navigateTo(`/sign-in?redirect=${back}`);
    else if (error.code === "MFA_ENROLLMENT_REQUIRED") await navigateTo(`/account/security/mfa?redirect=${back}`);
    else if (error.code === "MFA_CHALLENGE_REQUIRED" && !replayed && import.meta.client && (await stepUp.request())) {
      return call(request, true);
    }
    throw error;
  }

  return { api, v1, call };
}
