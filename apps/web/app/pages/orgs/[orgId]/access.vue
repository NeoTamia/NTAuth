<script setup lang="ts">
  // Service grants of the organization (spec 5.4): filters by service, status and member, "Donner
  // accès", deactivation and terminal revocation.
  import type { ServiceGrant } from "@neotamia/ntauth-contracts";
  import { Plus, Waypoints } from "@lucide/vue";
  import type { ServiceGrantQuery } from "~/lib/api/contract";
  import { GRANT_STATUS } from "~/lib/labels";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const { v1, call } = useApi();
  const { organization, readOnly } = useOrganization(orgId);
  const orgName = computed(() => organization.value?.name ?? "");
  useHead({ title: computed(() => `Accès aux services · ${orgName.value || "Organisation"}`) });

  const list = useCursorList<ServiceGrant, { service: string; status: string; userId: string }>({
    key: `org-grants:${orgId.value}`,
    filters: { service: "", status: "", userId: "" },
    fetchPage: (filters, cursor) => {
      const grantsApi = v1.organizations({ orgId: orgId.value })["service-grants"];
      return call(() => grantsApi.get({ query: compactQuery({ ...filters, cursor }) as ServiceGrantQuery }));
    },
  });

  const services = useAsyncData("services:all", () => call(() => v1.services.get({ query: { limit: 100 } })), {
    server: false,
  });
  const members = useAsyncData(
    () => `org-grant-members:${orgId.value}`,
    () => call(() => v1.organizations({ orgId: orgId.value }).members.get({ query: { limit: 100 } })),
    { server: false }
  );

  const serviceOptions = computed(() =>
    (services.data.value?.items ?? []).map(service => ({ value: service.key, label: service.name }))
  );
  const memberOptions = computed(() =>
    (members.data.value?.items ?? []).map(member => ({ value: member.userId, label: member.name || member.email }))
  );
  const statusOptions = (["active", "inactive", "revoked"] as const).map(status => ({
    value: status,
    label: GRANT_STATUS[status].label,
  }));
  const noActiveService = computed(
    () =>
      services.data.value !== null &&
      services.data.value !== undefined &&
      !services.data.value.items.some(service => service.status === "active")
  );

  const granting = ref(false);
  function changed(index: number, grant: ServiceGrant) {
    list.items.value.splice(index, 1, grant);
  }
  function created() {
    list.refresh();
  }
</script>

<template>
  <OrgFrame
    :org-id="orgId"
    title="Accès aux services"
    description="Qui peut entrer dans quel service pour cette organisation. Les droits fins viennent ensuite des policies."
  >
    <template #actions>
      <UiButton v-if="!readOnly" :disabled="noActiveService" @click="granting = true">
        <Plus aria-hidden="true" />Donner accès
      </UiButton>
    </template>

    <UiAlert v-if="noActiveService" tone="info" class="mb-4">
      Aucun service actif pour l'instant. Un administrateur de la plateforme doit d'abord créer ou réactiver un service.
    </UiAlert>

    <div class="mb-4 grid gap-2 sm:grid-cols-3">
      <div>
        <label for="grant-filter-service" class="sr-only">Service</label>
        <UiSelect
          id="grant-filter-service"
          v-model="list.filters.service"
          :options="serviceOptions"
          placeholder="Tous les services"
        />
      </div>
      <div>
        <label for="grant-filter-status" class="sr-only">Statut</label>
        <UiSelect
          id="grant-filter-status"
          v-model="list.filters.status"
          :options="statusOptions"
          placeholder="Tous les statuts"
        />
      </div>
      <div>
        <label for="grant-filter-user" class="sr-only">Membre</label>
        <UiSelect
          id="grant-filter-user"
          v-model="list.filters.userId"
          :options="memberOptions"
          placeholder="Tous les membres"
        />
      </div>
    </div>

    <div class="rounded-xl border border-line bg-surface">
      <AppTableSkeleton v-if="list.pending.value && list.items.value.length === 0" />
      <AppErrorState v-else-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="Waypoints"
        :title="list.filtered.value ? 'Aucun accès ne correspond à ces filtres.' : 'Aucun accès à un service.'"
        :description="
          list.filtered.value
            ? undefined
            : 'Sans accès, les membres ne peuvent obtenir aucun jeton pour les applications.'
        "
      >
        <UiButton v-if="list.filtered.value" size="sm" variant="secondary" @click="list.resetFilters">
          Effacer les filtres
        </UiButton>
        <UiButton v-else-if="!readOnly && !noActiveService" size="sm" @click="granting = true">Donner accès</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="grant-table">
          <thead>
            <tr>
              <th scope="col">Membre</th>
              <th scope="col">Service</th>
              <th scope="col">Statut</th>
              <th scope="col" class="max-md:hidden">Depuis</th>
              <th scope="col"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(grant, index) in list.items.value" :key="grant.id">
              <td class="max-w-56">
                <NuxtLink
                  :to="`/orgs/${orgId}/members/${grant.user.userId}`"
                  class="block truncate font-medium text-ink hover:underline"
                >
                  {{ grant.user.name || grant.user.email }}
                </NuxtLink>
                <span class="block truncate text-[0.8125rem] text-ink-muted">{{ grant.user.email }}</span>
              </td>
              <td class="font-mono">{{ grant.service }}</td>
              <td class="whitespace-nowrap">
                <UiBadge :tone="GRANT_STATUS[grant.status].tone">{{ GRANT_STATUS[grant.status].label }}</UiBadge>
              </td>
              <td class="text-ink-muted max-md:hidden">
                <AppRelativeTime :value="grant.revokedAt ?? grant.createdAt" />
              </td>
              <td class="w-12">
                <OrgGrantActions
                  :grant="grant"
                  :org-name="orgName"
                  :disabled="readOnly"
                  @changed="value => changed(index, value)"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <AppLoadMore
      :has-more="Boolean(list.nextCursor.value)"
      :loading="list.loadingMore.value"
      :error="list.moreError.value"
      :count="list.items.value.length"
      @more="list.loadMore"
    />

    <OrgGrantDialog v-model:open="granting" :org-id="orgId" :org-name="orgName" @created="created" />
  </OrgFrame>
</template>
