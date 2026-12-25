<script setup lang="ts">
  // OAuth client record (spec 5.5): fields, secret rotation (confidential only) and disabling.
  import type { OAuthClient } from "@neotamia/ntauth-contracts";
  import type { CreatedOAuthClient } from "~/lib/api/contract";
  import { formatDateTime } from "~/lib/format";
  import { scopeLabel } from "~/lib/labels";

  definePageMeta({ layout: "admin", middleware: "auth" });

  const route = useRoute();
  const clientId = computed(() => String(route.params.clientId));
  const { v1, call } = useApi();
  const toast = useToast();
  const state = useAsyncData<OAuthClient>(
    () => `admin.oauth-client:${clientId.value}`,
    () => call(() => v1["oauth-clients"]({ clientId: clientId.value }).get()),
    { watch: [clientId] }
  );
  const client = state.data;
  useHead({ title: computed(() => client.value?.name ?? "Client OAuth") });

  const editOpen = ref(false);
  const busy = ref(false);
  const formKey = ref(0);
  const rotateOpen = ref(false);
  const disableOpen = ref(false);
  const secret = ref<string | null>(null);

  watch(editOpen, value => value && (formKey.value += 1));

  async function saved({ client: updated }: CreatedOAuthClient) {
    client.value = updated;
    editOpen.value = false;
    toast.show("Client mis à jour.");
  }

  async function rotate() {
    const result = await call(() => v1["oauth-clients"]({ clientId: clientId.value }).secret.rotate.post({}));
    secret.value = result.clientSecret;
  }

  async function toggleDisabled() {
    const disabled = !client.value?.disabled;
    client.value = await call(() => v1["oauth-clients"]({ clientId: clientId.value }).patch({ disabled }));
    toast.show(disabled ? "Client désactivé." : "Client réactivé.");
  }
</script>

<template>
  <div class="max-w-4xl">
    <AppErrorState v-if="state.error.value && !client" :error="state.error.value" :retry="state.refresh" />
    <div v-else-if="!client" class="grid gap-4">
      <UiSkeleton class="h-8 w-64" />
      <UiSkeleton class="h-64 w-full rounded-xl" />
    </div>
    <template v-else>
      <AppPageHeader :title="client.name" :back="{ to: '/admin/oauth-clients', label: 'Clients OAuth' }">
        <template #badges>
          <UiBadge :tone="client.disabled ? 'neutral' : 'success'" data-testid="client-status">{{
            client.disabled ? "Désactivé" : "Actif"
          }}</UiBadge>
          <UiBadge tone="info">{{ client.type === "public" ? "Public" : "Confidentiel" }}</UiBadge>
        </template>
        <template #actions>
          <UiButton variant="secondary" @click="editOpen = true">Modifier</UiButton>
        </template>
      </AppPageHeader>

      <div class="grid gap-6">
        <AppSection title="Identité">
          <dl class="grid gap-4 text-sm sm:grid-cols-2">
            <div>
              <dt class="text-ink-muted">Identifiant</dt>
              <dd class="mt-0.5 flex items-center gap-1 font-mono text-ink">
                {{ client.clientId }}<UiCopyButton :value="client.clientId" label="Copier l'identifiant" />
              </dd>
            </div>
            <div>
              <dt class="text-ink-muted">Service et audience</dt>
              <dd class="mt-0.5 font-mono text-[0.8125rem] break-all text-ink">
                {{ client.service }} · {{ client.audience }}
              </dd>
            </div>
            <div>
              <dt class="text-ink-muted">Site</dt>
              <dd class="mt-0.5 break-all text-ink">{{ client.uri ?? "Non renseigné" }}</dd>
            </div>
            <div>
              <dt class="text-ink-muted">Consentement</dt>
              <dd class="mt-0.5 text-ink">
                {{ client.skipConsent ? "Non demandé (application interne)" : "Demandé une fois par organisation" }}
              </dd>
            </div>
            <div>
              <dt class="text-ink-muted">Créé</dt>
              <dd class="mt-0.5 text-ink">{{ formatDateTime(client.createdAt) }}</dd>
            </div>
            <div>
              <dt class="text-ink-muted">Modifié</dt>
              <dd class="mt-0.5 text-ink">{{ formatDateTime(client.updatedAt) }}</dd>
            </div>
          </dl>
        </AppSection>

        <AppSection title="Adresses">
          <h3 class="text-sm font-medium text-ink">Adresses de retour</h3>
          <ul class="mt-2 grid gap-1">
            <li
              v-for="uri in client.redirectUris"
              :key="uri"
              class="rounded-md bg-surface-2 px-2.5 py-1.5 font-mono text-[0.8125rem] break-all text-ink"
            >
              {{ uri }}
            </li>
          </ul>
          <h3 class="mt-5 text-sm font-medium text-ink">Adresses après déconnexion</h3>
          <p v-if="client.postLogoutRedirectUris.length === 0" class="mt-2 text-sm text-ink-muted">Aucune.</p>
          <ul v-else class="mt-2 grid gap-1">
            <li
              v-for="uri in client.postLogoutRedirectUris"
              :key="uri"
              class="rounded-md bg-surface-2 px-2.5 py-1.5 font-mono text-[0.8125rem] break-all text-ink"
            >
              {{ uri }}
            </li>
          </ul>
        </AppSection>

        <AppSection title="Scopes">
          <ul class="grid gap-2 sm:grid-cols-2">
            <li v-for="scope in client.scopes" :key="scope" class="rounded-lg border border-line px-3 py-2">
              <span class="block font-mono text-[0.8125rem] text-ink">{{ scope }}</span>
              <span class="block text-[0.8125rem] text-ink-muted">{{ scopeLabel(scope).title }}</span>
            </li>
          </ul>
        </AppSection>

        <AppSection title="Actions sensibles">
          <div class="grid gap-4">
            <div v-if="client.type === 'confidential'" class="flex flex-wrap items-center gap-3">
              <p class="min-w-0 flex-1 text-sm text-ink-muted">
                Générer un nouveau secret. L'ancien cesse de fonctionner immédiatement.
              </p>
              <UiButton size="sm" variant="secondary" @click="rotateOpen = true">Renouveler le secret</UiButton>
            </div>
            <div
              class="flex flex-wrap items-center gap-3"
              :class="client.type === 'confidential' ? 'border-t border-line pt-4' : ''"
            >
              <p class="min-w-0 flex-1 text-sm text-ink-muted">
                {{
                  client.disabled
                    ? "Le client ne peut plus obtenir de jeton. Réactivez-le pour rétablir l'accès."
                    : "Désactiver bloque toute nouvelle connexion et tout rafraîchissement de jeton."
                }}
              </p>
              <UiButton size="sm" :variant="client.disabled ? 'secondary' : 'danger-soft'" @click="disableOpen = true">
                {{ client.disabled ? "Réactiver" : "Désactiver" }}
              </UiButton>
            </div>
          </div>
        </AppSection>
      </div>

      <UiDialog v-model:open="editOpen" :title="`Modifier ${client.name}`" size="lg">
        <AdminOAuthClientForm
          :key="formKey"
          form-id="edit-client-form"
          :client="client"
          @saved="saved"
          @busy="busy = $event"
        />
        <template #footer>
          <UiButton variant="secondary" :disabled="busy" @click="editOpen = false">Annuler</UiButton>
          <UiButton type="submit" form="edit-client-form" :loading="busy">Enregistrer</UiButton>
        </template>
      </UiDialog>

      <UiConfirmDialog
        v-model:open="rotateOpen"
        :title="`Renouveler le secret de ${client.name}`"
        confirm-label="Renouveler le secret"
        :consequences="[
          'L\'ancien secret est révoqué immédiatement : l\'application échoue tant qu\'elle n\'a pas le nouveau.',
          'Le nouveau secret est affiché une seule fois.',
        ]"
        :action="rotate"
      />
      <UiConfirmDialog
        v-model:open="disableOpen"
        :title="client.disabled ? `Réactiver ${client.name}` : `Désactiver ${client.name}`"
        :confirm-label="client.disabled ? 'Réactiver' : 'Désactiver'"
        :tone="client.disabled ? 'primary' : 'danger'"
        :consequences="
          client.disabled
            ? ['Les utilisateurs pourront de nouveau se connecter à cette application.']
            : [
                'Aucune nouvelle connexion, aucun rafraîchissement de jeton pour cette application.',
                'Les jetons déjà émis restent valides jusqu\'à leur expiration (15 minutes au plus).',
              ]
        "
        :action="toggleDisabled"
      />
      <AdminSecretOnce :client-id="client.clientId" :secret="secret" @close="secret = null" />
    </template>
  </div>
</template>
