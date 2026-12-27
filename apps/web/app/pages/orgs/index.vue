<script setup lang="ts">
  // Administered organizations (spec 5.4). A platform admin sees every organization and can create
  // one; owners and admins see theirs. The server decides the list.
  import type { Organization } from "@neotamia/ntauth-contracts";
  import { Building2, Plus, Search } from "@lucide/vue";
  import { ORGANIZATION_STATUS } from "~/lib/labels";
  import { formatNumber } from "~/lib/format";

  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Organisations" });

  const { v1, call } = useApi();
  const toast = useToast();
  const { isPlatformAdmin } = useMe();
  const creating = ref(false);

  const list = useCursorList<Organization, { query: string; status: string }>({
    key: "orgs",
    filters: { query: "", status: "" },
    fetchPage: (filters, cursor) =>
      call(() =>
        v1.organizations.get({
          query: compactQuery({
            query: filters.query,
            status: filters.status as Organization["status"] | "",
            cursor,
          }) as { query?: string; status?: Organization["status"]; cursor?: string },
        })
      ),
  });

  const statusOptions = [
    { value: "active", label: "Actives" },
    { value: "suspended", label: "Suspendues" },
  ];

  async function created(organization: Organization) {
    toast.show(`Organisation ${organization.name} créée.`);
    await navigateTo(`/orgs/${organization.id}`);
  }
</script>

<template>
  <div>
    <AppPageHeader
      title="Organisations"
      :description="
        isPlatformAdmin
          ? 'Toutes les organisations de la plateforme.'
          : 'Les organisations dont vous êtes propriétaire ou administrateur.'
      "
    >
      <template v-if="isPlatformAdmin" #actions>
        <UiButton @click="creating = true"><Plus aria-hidden="true" />Créer une organisation</UiButton>
      </template>
    </AppPageHeader>

    <div class="mb-4 flex flex-col gap-2 sm:flex-row">
      <div class="relative flex-1">
        <label for="org-search" class="sr-only">Rechercher une organisation</label>
        <Search
          class="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-subtle"
          aria-hidden="true"
        />
        <UiInput
          id="org-search"
          v-model="list.filters.query"
          type="search"
          placeholder="Nom ou identifiant"
          class="pl-9"
        />
      </div>
      <label for="org-status" class="sr-only">Statut</label>
      <UiSelect
        id="org-status"
        v-model="list.filters.status"
        :options="statusOptions"
        placeholder="Tous les statuts"
        class="sm:w-48"
      />
    </div>

    <div class="rounded-xl border border-line bg-surface">
      <AppTableSkeleton v-if="list.pending.value && list.items.value.length === 0" />
      <AppErrorState v-else-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="Building2"
        :title="
          list.filtered.value
            ? 'Aucune organisation ne correspond à ces filtres.'
            : 'Vous n\'administrez aucune organisation.'
        "
        :description="
          list.filtered.value
            ? undefined
            : 'Un propriétaire peut vous nommer administrateur depuis la page des membres.'
        "
      >
        <UiButton v-if="list.filtered.value" variant="secondary" size="sm" @click="list.resetFilters"
          >Effacer les filtres</UiButton
        >
        <UiButton v-else-if="isPlatformAdmin" size="sm" @click="creating = true">Créer une organisation</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="org-table">
          <thead>
            <tr>
              <th scope="col">Organisation</th>
              <th scope="col" class="max-sm:hidden">Identifiant</th>
              <th scope="col">Statut</th>
              <th scope="col" class="text-right">Membres</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="org in list.items.value" :key="org.id">
              <td>
                <NuxtLink :to="`/orgs/${org.id}`" class="font-medium text-ink hover:underline">{{ org.name }}</NuxtLink>
              </td>
              <td class="font-mono text-xs text-ink-muted max-sm:hidden">{{ org.slug }}</td>
              <td>
                <UiBadge :tone="ORGANIZATION_STATUS[org.status].tone">{{
                  ORGANIZATION_STATUS[org.status].label
                }}</UiBadge>
              </td>
              <td class="text-right tabular-nums">{{ formatNumber(org.memberCount) }}</td>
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
    <OrgCreateDialog v-if="isPlatformAdmin" v-model:open="creating" @created="created" />
  </div>
</template>
