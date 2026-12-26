<script setup lang="ts">
  // Groups (spec 5.4): members of the organization gathered to receive the same policies.
  import type { Group } from "@neotamia/ntauth-contracts";
  import { Plus, UsersRound } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const { v1, call } = useApi();
  const toast = useToast();
  const { organization, readOnly } = useOrganization(orgId);
  useHead({ title: computed(() => `Groupes · ${organization.value?.name ?? "Organisation"}`) });

  const list = useCursorList<Group, Record<string, string>>({
    key: `org-groups:${orgId.value}`,
    filters: {},
    fetchPage: (_filters, cursor) =>
      call(() => v1.organizations({ orgId: orgId.value }).groups.get({ query: cursor ? { cursor } : {} })),
  });

  const createOpen = ref(false);
  const name = ref("");
  const busy = ref(false);
  const error = ref("");
  watch(createOpen, value => {
    if (value) {
      name.value = "";
      error.value = "";
    }
  });

  async function create() {
    if (busy.value) return;
    error.value = "";
    if (!name.value.trim()) {
      error.value = "Indiquez le nom du groupe.";
      return;
    }
    busy.value = true;
    try {
      const group = await call(() => v1.organizations({ orgId: orgId.value }).groups.post({ name: name.value.trim() }));
      createOpen.value = false;
      toast.show(`Groupe ${group.name} créé.`);
      await navigateTo(`/orgs/${orgId.value}/groups/${group.id}`);
    } catch (failure) {
      const apiError = asApiError(failure);
      error.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <OrgFrame :org-id="orgId" title="Groupes" description="Regroupez des membres pour leur attacher les mêmes policies.">
    <template #actions>
      <UiButton v-if="!readOnly" @click="createOpen = true"><Plus aria-hidden="true" />Créer un groupe</UiButton>
    </template>

    <div class="rounded-xl border border-line bg-surface">
      <AppTableSkeleton v-if="list.pending.value && list.items.value.length === 0" :rows="3" :columns="3" />
      <AppErrorState v-else-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="UsersRound"
        title="Aucun groupe."
        description="Un groupe évite d'attacher la même policy à chaque membre, un par un."
      >
        <UiButton v-if="!readOnly" size="sm" @click="createOpen = true">Créer un groupe</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="group-table">
          <thead>
            <tr>
              <th scope="col">Groupe</th>
              <th scope="col" class="text-right">Membres</th>
              <th scope="col" class="max-sm:hidden">Modifié</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="group in list.items.value" :key="group.id">
              <td>
                <NuxtLink :to="`/orgs/${orgId}/groups/${group.id}`" class="font-medium text-ink hover:underline">
                  {{ group.name }}
                </NuxtLink>
              </td>
              <td class="text-right tabular-nums">{{ group.memberCount }}</td>
              <td class="text-ink-muted max-sm:hidden"><AppRelativeTime :value="group.updatedAt" /></td>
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

    <UiDialog v-model:open="createOpen" title="Créer un groupe" size="sm">
      <form id="group-create-form" novalidate @submit.prevent="create">
        <UiField id="group-name" label="Nom du groupe" :error="error">
          <template #default="{ describedby, invalid }">
            <UiInput
              id="group-name"
              v-model="name"
              maxlength="160"
              autocomplete="off"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
      </form>
      <template #footer>
        <UiButton variant="secondary" :disabled="busy" @click="createOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="group-create-form" :loading="busy">Créer</UiButton>
      </template>
    </UiDialog>
  </OrgFrame>
</template>
