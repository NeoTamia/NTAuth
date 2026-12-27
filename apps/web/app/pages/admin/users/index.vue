<script setup lang="ts">
  // Users of the platform (spec 5.5): search, status and platform role filters kept in the URL.
  import type { UserSummary } from "@neotamia/ntauth-contracts";
  import { Search, Users } from "@lucide/vue";
  import { MFA_STATE, USER_STATUS } from "~/lib/labels";
  import type { UserListQuery } from "~/lib/api/contract";

  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Utilisateurs" });

  const { v1, call } = useApi();
  const list = useCursorList<UserSummary, { query: string; status: string; platformRole: string }>({
    key: "admin.users",
    filters: { query: "", status: "", platformRole: "" },
    fetchPage: (filters, cursor) =>
      call(() =>
        v1.users.get({
          query: compactQuery({
            query: filters.query.trim(),
            status: filters.status as UserListQuery["status"] | "",
            platformRole: filters.platformRole as UserListQuery["platformRole"] | "",
            cursor,
          }) as UserListQuery,
        })
      ),
  });

  const statusOptions = Object.entries(USER_STATUS).map(([value, entry]) => ({ value, label: entry.label }));
  const roleOptions = [{ value: "platform_admin", label: "Administrateurs de la plateforme" }];
</script>

<template>
  <div class="max-w-6xl">
    <AppPageHeader
      title="Utilisateurs"
      description="Tous les comptes NTAuth, leur statut, leur rôle plateforme et leur double authentification."
    />

    <div class="mb-4 grid gap-3 sm:grid-cols-[1fr_12rem_16rem]">
      <div class="relative">
        <label for="user-search" class="sr-only">Rechercher un utilisateur</label>
        <Search
          class="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-subtle"
          aria-hidden="true"
        />
        <UiInput
          id="user-search"
          v-model="list.filters.query"
          type="search"
          placeholder="Nom ou email"
          class="pl-9"
          autocomplete="off"
        />
      </div>
      <div>
        <label for="user-status" class="sr-only">Statut</label>
        <UiSelect
          id="user-status"
          v-model="list.filters.status"
          :options="statusOptions"
          placeholder="Tous les statuts"
        />
      </div>
      <div>
        <label for="user-role" class="sr-only">Rôle plateforme</label>
        <UiSelect
          id="user-role"
          v-model="list.filters.platformRole"
          :options="roleOptions"
          placeholder="Tous les rôles"
        />
      </div>
    </div>

    <div class="overflow-hidden rounded-xl border border-line bg-surface">
      <AppErrorState v-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppTableSkeleton v-else-if="list.pending.value && list.items.value.length === 0" :columns="5" />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="Users"
        :title="list.filtered.value ? 'Aucun utilisateur ne correspond à ces filtres.' : 'Aucun utilisateur.'"
      >
        <UiButton v-if="list.filtered.value" variant="secondary" size="sm" @click="list.resetFilters()"
          >Effacer les filtres</UiButton
        >
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="user-table">
          <thead>
            <tr>
              <th scope="col">Utilisateur</th>
              <th scope="col">Statut</th>
              <th scope="col" class="max-sm:hidden">Double authentification</th>
              <th scope="col" class="max-md:hidden">Organisations</th>
              <th scope="col" class="max-md:hidden">Créé</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="user in list.items.value" :key="user.id">
              <td>
                <NuxtLink :to="`/admin/users/${user.id}`" class="font-medium text-ink hover:underline">{{
                  user.name || "Compte supprimé"
                }}</NuxtLink>
                <span class="block max-w-[16rem] truncate text-[0.8125rem] text-ink-muted">{{ user.email }}</span>
                <UiBadge v-if="user.platformRoles.includes('platform_admin')" tone="accent" class="mt-1"
                  >Admin plateforme</UiBadge
                >
              </td>
              <td>
                <UiBadge :tone="USER_STATUS[user.status].tone">{{ USER_STATUS[user.status].label }}</UiBadge>
              </td>
              <td class="max-sm:hidden">
                <UiBadge :tone="MFA_STATE[user.mfaState].tone">{{ MFA_STATE[user.mfaState].label }}</UiBadge>
              </td>
              <td class="tabular-nums max-md:hidden">{{ user.organizationCount }}</td>
              <td class="text-ink-muted max-md:hidden"><AppRelativeTime :value="user.createdAt" /></td>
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
  </div>
</template>
