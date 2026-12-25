// GET /api/v1/me, shared by the shell (menu, elevation banner) and the account pages. The menu only
// reflects roles; every page still handles the server's 403 and 404 (spec 5.1).
import type { Me } from "@neotamia/ntauth-contracts";

export function useMe() {
  const { v1, call } = useApi();
  const state = useAsyncData<Me>("ntauth.me", () => call(() => v1.me.get()), { dedupe: "defer" });
  const me = state.data;
  const isPlatformAdmin = computed(() => me.value?.platformRoles.includes("platform_admin") ?? false);
  const administeredOrganizations = computed(
    () =>
      me.value?.memberships.filter(
        membership => membership.status === "active" && (membership.role === "owner" || membership.role === "admin")
      ) ?? []
  );
  return { ...state, me, isPlatformAdmin, administeredOrganizations };
}
