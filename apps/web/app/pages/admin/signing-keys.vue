<script setup lang="ts">
  // Signing keys (spec 5.5, P9): published keys, next scheduled rotation (90 days) and emergency
  // rotation. Scheduled: the previous key stays published 24 hours so tokens signed before remain
  // valid. Emergency: the previous keys are withdrawn at once and their tokens refused (V2-03).
  import type { SigningKey } from "@neotamia/ntauth-contracts";
  import { KeyRound } from "@lucide/vue";
  import { formatDate, formatDateTime } from "~/lib/format";

  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Clés de signature" });

  const { v1, call } = useApi();
  const toast = useToast();
  const state = useAsyncData<SigningKey[]>(
    "admin.signing-keys",
    async () => (await call(() => v1.oauth["signing-keys"].get())).items
  );
  const keys = computed(() =>
    [...(state.data.value ?? [])].toSorted(
      (a, b) => Number(b.active) - Number(a.active) || new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    )
  );
  const activeKey = computed(() => keys.value.find(key => key.active));
  const nextRotation = computed(() =>
    activeKey.value ? new Date(new Date(activeKey.value.createdAt).getTime() + 90 * 24 * 3600_000) : undefined
  );

  const rotateOpen = ref(false);
  const reason = ref("emergency");
  const reasonOptions = [
    { value: "emergency", label: "Urgence : clé compromise ou suspectée" },
    { value: "scheduled", label: "Rotation planifiée anticipée" },
  ];

  async function rotate() {
    const result = await call(() =>
      v1.oauth["signing-keys"].rotate.post({ reason: reason.value === "scheduled" ? "scheduled" : "emergency" })
    );
    await state.refresh();
    toast.show(`Nouvelle clé active : ${result.currentKid}.`);
  }
</script>

<template>
  <div class="max-w-5xl">
    <AppPageHeader
      title="Clés de signature"
      description="Les clés ES256 publiées dans le JWKS. Rotation automatique tous les 90 jours ; l'ancienne clé reste publiée 24 heures, sauf rotation d'urgence."
    >
      <template #actions>
        <UiButton variant="danger-soft" @click="rotateOpen = true">Rotation d'urgence</UiButton>
      </template>
    </AppPageHeader>

    <AppErrorState v-if="state.error.value" :error="state.error.value" :retry="state.refresh" />
    <div v-else-if="!state.data.value" class="grid gap-3">
      <UiSkeleton class="h-20 w-full rounded-xl" />
      <UiSkeleton class="h-48 w-full rounded-xl" />
    </div>
    <template v-else>
      <AppSection class="mb-6">
        <dl class="grid gap-4 text-sm sm:grid-cols-3">
          <div>
            <dt class="text-ink-muted">Clé active</dt>
            <dd class="mt-0.5 font-mono text-[0.8125rem] break-all text-ink">{{ activeKey?.kid ?? "Aucune" }}</dd>
          </div>
          <div>
            <dt class="text-ink-muted">Créée</dt>
            <dd class="mt-0.5 text-ink">{{ activeKey ? formatDateTime(activeKey.createdAt) : "Non applicable" }}</dd>
          </div>
          <div>
            <dt class="text-ink-muted">Prochaine rotation</dt>
            <dd class="mt-0.5 text-ink" data-testid="next-rotation">
              {{ nextRotation ? formatDate(nextRotation) : "À la première émission de jeton" }}
            </dd>
          </div>
        </dl>
      </AppSection>

      <div class="overflow-hidden rounded-xl border border-line bg-surface">
        <AppEmptyState
          v-if="keys.length === 0"
          :icon="KeyRound"
          title="Aucune clé encore générée."
          description="NTAuth crée la première clé à la première émission de jeton."
        />
        <div v-else class="overflow-x-auto">
          <table class="data-table" data-testid="signing-key-table">
            <thead>
              <tr>
                <th scope="col">Identifiant (kid)</th>
                <th scope="col">Statut</th>
                <th scope="col" class="max-sm:hidden">Créée</th>
                <th scope="col" class="max-sm:hidden">Expiration</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="key in keys" :key="key.kid">
                <td class="font-mono text-[0.8125rem] break-all">{{ key.kid }}</td>
                <td>
                  <UiBadge :tone="key.active ? 'success' : 'neutral'">{{ key.active ? "Active" : "Publiée" }}</UiBadge>
                </td>
                <td class="text-ink-muted max-sm:hidden"><AppRelativeTime :value="key.createdAt" /></td>
                <td class="text-ink-muted max-sm:hidden">
                  <AppRelativeTime v-if="key.expiresAt" :value="key.expiresAt" />
                  <span v-else>Aucune</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>

    <UiConfirmDialog
      v-model:open="rotateOpen"
      title="Rotation d'urgence de la clé de signature"
      confirm-label="Lancer la rotation"
      :consequences="
        reason === 'scheduled'
          ? [
              'Une nouvelle clé signe tous les jetons émis à partir de maintenant.',
              'L\'ancienne clé reste publiée 24 heures : les jetons déjà émis restent valides jusqu\'à leur expiration.',
              'Les applications qui gardent le JWKS en cache doivent le recharger.',
            ]
          : [
              'Une nouvelle clé signe tous les jetons émis à partir de maintenant.',
              'Les anciennes clés sont retirées immédiatement du JWKS : tous les jetons qu\'elles ont signés sont refusés.',
              'Les applications devront obtenir de nouveaux jetons (rafraîchissement ou nouvelle connexion).',
            ]
      "
      :action="rotate"
    >
      <UiField id="rotation-reason" label="Raison" class="mt-4">
        <UiSelect id="rotation-reason" v-model="reason" :options="reasonOptions" />
      </UiField>
    </UiConfirmDialog>
  </div>
</template>
