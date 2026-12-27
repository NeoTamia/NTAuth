<script setup lang="ts">
  // Members (spec 5.4): filters by role, status and text, role change limited by the actor,
  // suspension, reactivation and removal with their consequences.
  import type { Member } from "@neotamia/ntauth-contracts";
  import { Mail, Search, Users } from "@lucide/vue";
  import type { MemberQuery } from "~/lib/api/contract";
  import { MEMBERSHIP_STATUS, ROLE_LABELS, ROLE_OPTIONS_ALL } from "~/lib/labels";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const { v1, call } = useApi();
  const { me } = useMe();
  const { organization, readOnly, isOwner } = useOrganization(orgId);
  useHead({ title: computed(() => `Membres · ${organization.value?.name ?? "Organisation"}`) });

  const list = useCursorList<Member, { query: string; role: string; status: string }>({
    key: `org-members:${orgId.value}`,
    filters: { query: "", role: "", status: "" },
    fetchPage: (filters, cursor) =>
      call(() =>
        v1
          .organizations({ orgId: orgId.value })
          .members.get({ query: compactQuery({ ...filters, cursor }) as MemberQuery })
      ),
  });

  const statusOptions = [
    { value: "active", label: MEMBERSHIP_STATUS.active.label },
    { value: "suspended", label: MEMBERSHIP_STATUS.suspended.label },
    { value: "removed", label: MEMBERSHIP_STATUS.removed.label },
  ];
  const onlyActor = computed(
    () => !list.filtered.value && list.items.value.length === 1 && list.items.value[0]?.userId === me.value?.id
  );
  const orgName = computed(() => organization.value?.name ?? "");

  function changed(index: number, member: Member | null) {
    if (member) list.items.value.splice(index, 1, member);
    else list.refresh();
  }
</script>

<template>
  <OrgFrame :org-id="orgId" title="Membres" description="Les personnes de l'organisation, leur rôle et leur statut.">
    <template #actions>
      <UiButton v-if="!readOnly" as-child>
        <NuxtLink :to="`/orgs/${orgId}/invitations?invite=1`"><Mail aria-hidden="true" />Inviter</NuxtLink>
      </UiButton>
    </template>

    <div class="mb-4 flex flex-col gap-2 sm:flex-row">
      <div class="relative flex-1">
        <label for="member-search" class="sr-only">Rechercher un membre</label>
        <Search
          class="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-subtle"
          aria-hidden="true"
        />
        <UiInput
          id="member-search"
          v-model="list.filters.query"
          type="search"
          placeholder="Nom ou email"
          class="pl-9"
        />
      </div>
      <label for="member-role-filter" class="sr-only">Rôle</label>
      <UiSelect
        id="member-role-filter"
        v-model="list.filters.role"
        :options="ROLE_OPTIONS_ALL"
        placeholder="Tous les rôles"
        class="sm:w-44"
      />
      <label for="member-status-filter" class="sr-only">Statut</label>
      <UiSelect
        id="member-status-filter"
        v-model="list.filters.status"
        :options="statusOptions"
        placeholder="Actifs et suspendus"
        class="sm:w-48"
      />
    </div>

    <UiAlert v-if="onlyActor && !readOnly" tone="info" title="Vous êtes seul dans cette organisation" class="mb-4">
      Invitez les personnes qui doivent accéder aux applications de {{ orgName }}.
      <template #actions>
        <UiButton as-child size="sm">
          <NuxtLink :to="`/orgs/${orgId}/invitations?invite=1`">Inviter un membre</NuxtLink>
        </UiButton>
      </template>
    </UiAlert>

    <div class="rounded-xl border border-line bg-surface">
      <AppTableSkeleton v-if="list.pending.value && list.items.value.length === 0" />
      <AppErrorState v-else-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="Users"
        :title="list.filtered.value ? 'Aucun membre ne correspond à ces filtres.' : 'Aucun membre.'"
      >
        <UiButton v-if="list.filtered.value" size="sm" variant="secondary" @click="list.resetFilters">
          Effacer les filtres
        </UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="member-table">
          <thead>
            <tr>
              <th scope="col">Membre</th>
              <th scope="col">Rôle</th>
              <th scope="col">Statut</th>
              <th scope="col" class="max-md:hidden">Membre depuis</th>
              <th scope="col"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(member, index) in list.items.value"
              :key="member.userId"
              :data-testid="`member-${member.userId}`"
            >
              <td class="max-w-56">
                <NuxtLink
                  :to="`/orgs/${orgId}/members/${member.userId}`"
                  class="block truncate font-medium text-ink hover:underline"
                >
                  {{ member.name || member.email }}
                </NuxtLink>
                <span class="block truncate text-[0.8125rem] text-ink-muted">{{ member.email }}</span>
              </td>
              <td class="whitespace-nowrap">{{ ROLE_LABELS[member.role] }}</td>
              <td class="whitespace-nowrap">
                <UiBadge :tone="MEMBERSHIP_STATUS[member.status].tone">{{
                  MEMBERSHIP_STATUS[member.status].label
                }}</UiBadge>
                <UiBadge v-if="member.userStatus !== 'active'" tone="neutral" class="ml-1">Compte inactif</UiBadge>
              </td>
              <td class="text-ink-muted max-md:hidden"><AppRelativeTime :value="member.joinedAt" /></td>
              <td class="w-12">
                <OrgMemberActions
                  :org-id="orgId"
                  :org-name="orgName"
                  :member="member"
                  :can-manage-owners="isOwner"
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
  </OrgFrame>
</template>
