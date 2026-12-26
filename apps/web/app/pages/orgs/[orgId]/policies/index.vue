<script setup lang="ts">
  // Policies of an organization (spec 5.4): filter by service and status, version and attachment
  // count, creation from a proposed read policy.
  import type { Policy } from "@neotamia/ntauth-contracts";
  import { Plus, ScrollText } from "@lucide/vue";
  import { ACTIVE_STATUS } from "~/lib/labels";

  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Policies" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const { v1, call } = useApi();
  const { readOnly } = useOrganization(orgId);

  const services = useAsyncData("policy-services", () => call(() => v1.services.get({ query: { limit: 100 } })));
  const serviceList = computed(() => services.data.value?.items ?? []);
  const serviceName = (key: string) => serviceList.value.find(service => service.key === key)?.name ?? key;

  const list = useCursorList<Policy, { service: string; status: string }>({
    key: `policies:${orgId.value}`,
    filters: { service: "", status: "" },
    fetchPage: (filters, cursor) =>
      call(() =>
        v1.organizations({ orgId: orgId.value }).policies.get({
          query: compactQuery({
            service: filters.service,
            status: filters.status as Policy["status"] | "",
            cursor,
            limit: 50,
          }) as { service?: string; status?: Policy["status"]; cursor?: string; limit?: number },
        })
      ),
  });

  const createOpen = ref(false);
  const serviceOptions = computed(() =>
    serviceList.value.map(service => ({ value: service.key, label: service.name }))
  );
</script>

<template>
  <OrgFrame
    :org-id="orgId"
    title="Policies"
    description="Documents de droits par service, attachés à des membres, des groupes ou des rôles. Sans policy applicable, l'accès est refusé."
  >
    <template v-if="!readOnly" #actions>
      <UiButton @click="createOpen = true"><Plus aria-hidden="true" /> Créer une policy</UiButton>
    </template>

    <AppSection flush>
      <div class="flex flex-wrap gap-3 px-4 pt-4 sm:px-5">
        <div class="w-full sm:w-56">
          <label for="filter-service" class="sr-only">Service</label>
          <UiSelect
            id="filter-service"
            v-model="list.filters.service"
            :options="serviceOptions"
            placeholder="Tous les services"
          />
        </div>
        <div class="w-full sm:w-44">
          <label for="filter-status" class="sr-only">Statut</label>
          <UiSelect
            id="filter-status"
            v-model="list.filters.status"
            :options="[
              { value: 'active', label: 'Actives' },
              { value: 'inactive', label: 'Inactives' },
            ]"
            placeholder="Tous les statuts"
          />
        </div>
        <UiButton v-if="list.filtered.value" variant="ghost" @click="list.resetFilters()">Effacer les filtres</UiButton>
      </div>

      <div class="mt-4">
        <AppTableSkeleton v-if="list.pending.value && list.items.value.length === 0" :rows="4" :columns="5" />
        <AppErrorState v-else-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
        <AppEmptyState
          v-else-if="list.items.value.length === 0 && list.filtered.value"
          :icon="ScrollText"
          title="Aucune policy ne correspond à ces filtres"
        >
          <UiButton variant="secondary" size="sm" @click="list.resetFilters()">Effacer les filtres</UiButton>
        </AppEmptyState>
        <AppEmptyState
          v-else-if="list.items.value.length === 0"
          :icon="ScrollText"
          title="Aucune policy pour l'instant"
          description="Commencez par une policy de lecture : elle autorise l'action de lecture du service sur toutes ses ressources. Vous pourrez l'affiner ensuite."
        >
          <UiButton v-if="!readOnly" @click="createOpen = true">Partir d'une policy de lecture</UiButton>
        </AppEmptyState>
        <div v-else class="overflow-x-auto border-t border-line">
          <table class="data-table" data-testid="policy-table">
            <thead>
              <tr>
                <th scope="col">Nom</th>
                <th scope="col" class="max-sm:hidden">Service</th>
                <th scope="col">Statut</th>
                <th scope="col" class="max-sm:hidden">Version</th>
                <th scope="col" class="max-sm:hidden">Attachements</th>
                <th scope="col" class="max-md:hidden">Modifiée</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="policy in list.items.value" :key="policy.id">
                <td>
                  <NuxtLink :to="`/orgs/${orgId}/policies/${policy.id}`" class="font-medium text-ink hover:underline">{{
                    policy.name
                  }}</NuxtLink>
                  <span class="block text-[0.8125rem] text-ink-muted sm:hidden"
                    >{{ serviceName(policy.service) }} · v{{ policy.currentVersion }}</span
                  >
                </td>
                <td class="max-sm:hidden">{{ serviceName(policy.service) }}</td>
                <td>
                  <UiBadge :tone="ACTIVE_STATUS[policy.status].tone">{{
                    policy.status === "active" ? "Active" : "Inactive"
                  }}</UiBadge>
                </td>
                <td class="font-mono tabular-nums max-sm:hidden">v{{ policy.currentVersion }}</td>
                <td class="tabular-nums max-sm:hidden">{{ policy.attachmentCount }}</td>
                <td class="text-ink-muted max-md:hidden"><AppRelativeTime :value="policy.updatedAt" /></td>
              </tr>
            </tbody>
          </table>
        </div>
        <AppLoadMore
          v-if="list.items.value.length"
          :has-more="Boolean(list.nextCursor.value)"
          :loading="list.loadingMore.value"
          :error="list.moreError.value"
          :count="list.items.value.length"
          @more="list.loadMore()"
        />
      </div>
    </AppSection>

    <PolicyCreateDialog
      v-model:open="createOpen"
      :org-id="orgId"
      :services="serviceList"
      :initial-service="list.filters.service || undefined"
    />
  </OrgFrame>
</template>
