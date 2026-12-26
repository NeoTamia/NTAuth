<script setup lang="ts">
  // Connected applications (NTAUTH-138): the consents the person gave, one per application and
  // organization, and their revocation. Revoking ends the application's access at once, including
  // the access it keeps after sign-out (offline_access); the next use asks for consent again.
  import type { OAuthConsent } from "@neotamia/ntauth-contracts";
  import { AppWindow } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { formatDate } from "~/lib/format";
  import { scopeLabel } from "~/lib/labels";

  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Applications connectées" });

  const { v1, call } = useApi();
  const toast = useToast();
  const state = useAsyncData<OAuthConsent[]>(
    "account.applications",
    async () => (await call(() => v1.me["oauth-consents"].get())).items
  );

  const target = ref<OAuthConsent>();
  const revokeOpen = ref(false);

  function askRevoke(consent: OAuthConsent) {
    target.value = consent;
    revokeOpen.value = true;
  }

  const targetLabel = computed(() =>
    target.value?.organization
      ? `${target.value.client.name} (${target.value.organization.name})`
      : (target.value?.client.name ?? "")
  );

  async function revoke() {
    const consent = target.value;
    if (!consent) return;
    try {
      await call(() => v1.me["oauth-consents"]({ consentId: consent.id }).delete());
    } catch (failure) {
      // Already revoked (another tab or device): the list only needs to catch up.
      if (asApiError(failure).code !== "NOT_FOUND") throw failure;
    }
    await state.refresh();
    toast.show(`${consent.client.name} n'a plus accès à votre compte.`);
  }
</script>

<template>
  <div class="max-w-3xl">
    <AppPageHeader
      title="Applications connectées"
      description="Les applications que vous avez autorisées à utiliser votre compte NTAuth, pour chaque organisation."
    />

    <AppSection flush>
      <AppTableSkeleton v-if="state.pending.value && !state.data.value" :rows="2" :columns="3" />
      <AppErrorState v-else-if="state.error.value" :error="state.error.value" :retry="state.refresh" compact />
      <AppEmptyState
        v-else-if="(state.data.value ?? []).length === 0"
        :icon="AppWindow"
        title="Aucune application connectée"
        description="Quand vous autorisez une application à utiliser votre compte, elle apparaît ici et vous pouvez lui retirer l'accès."
        data-testid="applications-empty"
      />
      <ul v-else class="divide-y divide-line" data-testid="application-list">
        <li
          v-for="consent in state.data.value"
          :key="consent.id"
          class="grid gap-3 px-4 py-4 sm:grid-cols-[1fr_auto] sm:items-start sm:px-5"
          :data-testid="`application-${consent.client.clientId}`"
        >
          <div class="grid min-w-0 gap-2.5">
            <OauthClientBadge :client="consent.client" size="sm" />
            <p class="text-sm text-ink">
              <template v-if="consent.organization"
                >Pour l'organisation <span class="font-medium">{{ consent.organization.name }}</span></template
              >
              <template v-else>Sans organisation</template>
            </p>
            <ul class="flex flex-wrap gap-1.5" :aria-label="`Permissions accordées à ${consent.client.name}`">
              <li v-for="scope in consent.scopes" :key="scope">
                <UiBadge>{{ scopeLabel(scope).title }}</UiBadge>
              </li>
            </ul>
            <p class="text-[0.8125rem] text-ink-muted">
              Autorisée le {{ formatDate(consent.createdAt) }} ·
              <template v-if="consent.lastUsedAt"
                >dernière utilisation <AppRelativeTime :value="consent.lastUsedAt"
              /></template>
              <template v-else>pas encore utilisée</template>
            </p>
          </div>
          <div>
            <UiButton
              size="sm"
              variant="danger-soft"
              :aria-label="`Révoquer l'accès de ${consent.client.name}${consent.organization ? ` pour ${consent.organization.name}` : ''}`"
              @click="askRevoke(consent)"
            >
              Révoquer l'accès
            </UiButton>
          </div>
        </li>
      </ul>
    </AppSection>

    <UiConfirmDialog
      v-model:open="revokeOpen"
      :title="`Révoquer l'accès de ${targetLabel}`"
      :consequences="[
        'L\'application perd immédiatement l\'accès à votre compte, y compris l\'accès qu\'elle garde après votre déconnexion.',
        'Ses sessions en cours dans l\'application peuvent se fermer.',
        'Pour l\'utiliser à nouveau, il faudra l\'autoriser une nouvelle fois.',
      ]"
      confirm-label="Révoquer l'accès"
      :action="revoke"
    />
  </div>
</template>
