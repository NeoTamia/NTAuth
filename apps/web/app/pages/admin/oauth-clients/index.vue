<script setup lang="ts">
  // OAuth clients (spec 5.5): list and creation. A confidential client's secret is shown once.
  import type { OAuthClient } from "@neotamia/ntauth-contracts";
  import { BookKey, Plus } from "@lucide/vue";
  import type { CreatedOAuthClient } from "~/lib/api/contract";

  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Clients OAuth" });

  const { v1, call } = useApi();
  const toast = useToast();
  const list = useCursorList<OAuthClient, Record<string, string>>({
    key: "admin.oauth-clients",
    filters: {},
    fetchPage: (_filters, cursor) => call(() => v1["oauth-clients"].get({ query: compactQuery({ cursor }) })),
  });

  const createOpen = ref(false);
  const busy = ref(false);
  const formKey = ref(0);
  const secret = ref<{ clientId: string; value: string } | null>(null);

  watch(createOpen, value => value && (formKey.value += 1));

  async function created({ client, clientSecret }: CreatedOAuthClient) {
    createOpen.value = false;
    await list.refresh();
    if (clientSecret) secret.value = { clientId: client.clientId, value: clientSecret };
    else toast.show(`Client ${client.name} créé.`);
  }

  function secretClosed() {
    const clientId = secret.value?.clientId;
    secret.value = null;
    if (clientId) void navigateTo(`/admin/oauth-clients/${clientId}`);
  }
</script>

<template>
  <div class="max-w-6xl">
    <AppPageHeader title="Clients OAuth" description="Les applications autorisées à demander une connexion NTAuth.">
      <template #actions>
        <UiButton @click="createOpen = true"><Plus aria-hidden="true" />Créer un client</UiButton>
      </template>
    </AppPageHeader>

    <div class="overflow-hidden rounded-xl border border-line bg-surface">
      <AppErrorState v-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppTableSkeleton v-else-if="list.pending.value && list.items.value.length === 0" />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="BookKey"
        title="Aucun client OAuth."
        description="Créez un client pour chaque application qui utilise la connexion NTAuth."
      >
        <UiButton size="sm" @click="createOpen = true">Créer un client</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="oauth-client-table">
          <thead>
            <tr>
              <th scope="col">Client</th>
              <th scope="col">Type</th>
              <th scope="col" class="max-sm:hidden">Service</th>
              <th scope="col">Statut</th>
              <th scope="col" class="max-md:hidden">Modifié</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="client in list.items.value" :key="client.clientId">
              <td>
                <NuxtLink
                  :to="`/admin/oauth-clients/${client.clientId}`"
                  class="font-medium text-ink hover:underline"
                  >{{ client.name }}</NuxtLink
                >
                <span class="block font-mono text-xs text-ink-subtle">{{ client.clientId }}</span>
              </td>
              <td>{{ client.type === "public" ? "Public" : "Confidentiel" }}</td>
              <td class="font-mono text-[0.8125rem] max-sm:hidden">{{ client.service }}</td>
              <td>
                <UiBadge :tone="client.disabled ? 'neutral' : 'success'">{{
                  client.disabled ? "Désactivé" : "Actif"
                }}</UiBadge>
              </td>
              <td class="text-ink-muted max-md:hidden"><AppRelativeTime :value="client.updatedAt" /></td>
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

    <UiDialog v-model:open="createOpen" title="Créer un client OAuth" size="lg">
      <AdminOAuthClientForm :key="formKey" form-id="create-client-form" @saved="created" @busy="busy = $event" />
      <template #footer>
        <UiButton variant="secondary" :disabled="busy" @click="createOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="create-client-form" :loading="busy">Créer le client</UiButton>
      </template>
    </UiDialog>

    <AdminSecretOnce :client-id="secret?.clientId ?? ''" :secret="secret?.value ?? null" @close="secretClosed" />
  </div>
</template>
