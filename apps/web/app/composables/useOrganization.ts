// The organization of an /orgs/:orgId page, shared by its frame and its content (same key).
import type { Organization } from "@neotamia/ntauth-contracts";

export function useOrganization(orgId: MaybeRefOrGetter<string>) {
  const { v1, call } = useApi();
  const { isPlatformAdmin, me } = useMe();
  const state = useAsyncData<Organization>(
    () => `org:${toValue(orgId)}`,
    () => call(() => v1.organizations({ orgId: toValue(orgId) }).get()),
    { watch: [() => toValue(orgId)] }
  );
  const myRole = computed(
    () =>
      me.value?.memberships.find(entry => entry.organizationId === toValue(orgId) && entry.status === "active")?.role
  );
  /** A suspended organization keeps its pages readable; only a platform admin may still act. */
  const readOnly = computed(() => state.data.value?.status === "suspended" && !isPlatformAdmin.value);
  const isOwner = computed(() => myRole.value === "owner" || (isPlatformAdmin.value && myRole.value !== "admin"));
  return { ...state, organization: state.data, myRole, readOnly, isOwner };
}
