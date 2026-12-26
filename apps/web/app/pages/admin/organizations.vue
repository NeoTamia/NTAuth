<script setup lang="ts">
  // Every organization of the platform (spec 5.5): search, status filter, creation and suspension.
  import type { Organization } from "@neotamia/ntauth-contracts";
  import { Building2, Plus, Search } from "@lucide/vue";
  import type { OrganizationListQuery } from "~/lib/api/contract";
  import { ORGANIZATION_STATUS } from "~/lib/labels";
  import type { MenuItem } from "~/lib/ui";

  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Organisations" });

  const { v1, call } = useApi();
  const toast = useToast();
  const list = useCursorList<Organization, { query: string; status: string }>({
    key: "admin.organizations",
    filters: { query: "", status: "" },
    fetchPage: (filters, cursor) =>
      call(() =>
        v1.organizations.get({
          query: compactQuery({
            query: filters.query.trim(),
            status: filters.status as OrganizationListQuery["status"] | "",
            cursor,
          }) as OrganizationListQuery,
        })
      ),
  });

  const createOpen = ref(false);
  const target = ref<Organization>();
  const statusOpen = ref(false);

  function created(organization: Organization) {
    toast.show(`Organisation ${organization.name} créée.`);
    return navigateTo(`/orgs/${organization.id}`);
  }

  function askStatus(organization: Organization) {
    target.value = organization;
    statusOpen.value = true;
  }

  async function toggleStatus() {
    const organization = target.value;
    if (!organization) return;
    const status = organization.status === "active" ? "suspended" : "active";
    await call(() => v1.organizations({ orgId: organization.id }).patch({ status }));
    toast.show(status === "suspended" ? `${organization.name} est suspendue.` : `${organization.name} est réactivée.`);
    await list.refresh();
  }

  function menu(organization: Organization): MenuItem[] {
    return [
      { label: "Ouvrir", onSelect: () => navigateTo(`/orgs/${organization.id}`) },
      {
        label: organization.status === "active" ? "Suspendre" : "Réactiver",
        tone: organization.status === "active" ? "danger" : undefined,
        separatorBefore: true,
        onSelect: () => askStatus(organization),
      },
    ];
  }

  const statusOptions = Object.entries(ORGANIZATION_STATUS).map(([value, entry]) => ({ value, label: entry.label }));
</script>

<template>
  <div class="max-w-6xl">
    <AppPageHeader title="Organisations" description="Toutes les organisations de la plateforme.">
      <template #actions>
        <UiButton @click="createOpen = true"><Plus aria-hidden="true" />Créer une organisation</UiButton>
      </template>
    </AppPageHeader>

    <div class="mb-4 grid gap-3 sm:grid-cols-[1fr_12rem]">
      <div class="relative">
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
          autocomplete="off"
        />
      </div>
      <div>
        <label for="org-status" class="sr-only">Statut</label>
        <UiSelect
          id="org-status"
          v-model="list.filters.status"
          :options="statusOptions"
          placeholder="Tous les statuts"
        />
      </div>
    </div>

    <div class="overflow-hidden rounded-xl border border-line bg-surface">
      <AppErrorState v-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppTableSkeleton v-else-if="list.pending.value && list.items.value.length === 0" />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="Building2"
        :title="
          list.filtered.value
            ? 'Aucune organisation ne correspond à ces filtres.'
            : 'Aucune organisation pour le moment.'
        "
      >
        <UiButton v-if="list.filtered.value" variant="secondary" size="sm" @click="list.resetFilters()"
          >Effacer les filtres</UiButton
        >
        <UiButton v-else size="sm" @click="createOpen = true">Créer une organisation</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="admin-org-table">
          <thead>
            <tr>
              <th scope="col">Organisation</th>
              <th scope="col">Statut</th>
              <th scope="col" class="max-sm:hidden">Membres</th>
              <th scope="col" class="max-md:hidden">Créée</th>
              <th scope="col"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="organization in list.items.value" :key="organization.id">
              <td>
                <NuxtLink :to="`/orgs/${organization.id}`" class="font-medium text-ink hover:underline">{{
                  organization.name
                }}</NuxtLink>
                <span class="block font-mono text-xs text-ink-subtle">{{ organization.slug }}</span>
              </td>
              <td>
                <UiBadge :tone="ORGANIZATION_STATUS[organization.status].tone">{{
                  ORGANIZATION_STATUS[organization.status].label
                }}</UiBadge>
              </td>
              <td class="tabular-nums max-sm:hidden">{{ organization.memberCount }}</td>
              <td class="text-ink-muted max-md:hidden"><AppRelativeTime :value="organization.createdAt" /></td>
              <td class="w-0 text-right">
                <UiMenu :items="menu(organization)">
                  <UiButton variant="ghost" size="sm" :aria-label="`Actions pour ${organization.name}`"
                    >Actions</UiButton
                  >
                </UiMenu>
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
      @more="list.loadMore()"
    />

    <OrgCreateDialog v-model:open="createOpen" @created="created" />
    <UiConfirmDialog
      v-model:open="statusOpen"
      :title="
        target?.status === 'active'
          ? `Suspendre l'organisation ${target?.name}`
          : `Réactiver l'organisation ${target?.name}`
      "
      :confirm-label="target?.status === 'active' ? 'Suspendre' : 'Réactiver'"
      :tone="target?.status === 'active' ? 'danger' : 'primary'"
      :consequences="
        target?.status === 'active'
          ? [
              'Ses membres ne peuvent plus obtenir de jeton pour les applications.',
              'Ses administrateurs ne peuvent plus la modifier ; seul un administrateur de la plateforme peut la réactiver.',
            ]
          : ['Ses membres retrouvent l\'accès aux applications selon leurs droits.']
      "
      :action="toggleStatus"
    />
  </div>
</template>
