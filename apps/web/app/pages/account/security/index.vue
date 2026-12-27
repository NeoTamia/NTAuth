<script setup lang="ts">
  // Security (spec 5.3): password change (other sessions are closed, the page says so), active
  // sessions with revocation, MFA summary.
  import { Fingerprint, Laptop, Smartphone } from "@lucide/vue";
  import type { AuthSessionEntry } from "~/composables/useAuthSession";
  import { asApiError } from "~/lib/api-error";
  import { describeUserAgent, formatDate } from "~/lib/format";
  import { MFA_STATE } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Sécurité" });

  const { v1, call } = useApi();
  const auth = useAuthSession();
  const toast = useToast();
  const { me } = useMe();

  // --- Password -------------------------------------------------------------------------------
  const current = ref("");
  const next = ref("");
  const confirmation = ref("");
  const changing = ref(false);
  const passwordDone = ref(false);
  const fields = useFormErrors({ currentPassword: "current-password", newPassword: "new-password" });
  const countdown = useCountdown();

  async function changePassword() {
    if (changing.value) return;
    fields.clear();
    passwordDone.value = false;
    if (!current.value) fields.set("currentPassword", "Saisissez votre mot de passe actuel.");
    if (next.value.length < 12 || next.value.length > 128)
      fields.set("newPassword", "Le nouveau mot de passe doit contenir 12 à 128 caractères.");
    else if (next.value !== confirmation.value)
      fields.set("newPassword", "Les deux mots de passe ne sont pas identiques.");
    const first = Object.keys(fields.errors.value)[0];
    if (first) {
      document.getElementById(first === "currentPassword" ? "current-password" : "new-password")?.focus();
      return;
    }
    changing.value = true;
    try {
      await call(() => v1.password.change.post({ currentPassword: current.value, newPassword: next.value }));
      current.value = "";
      next.value = "";
      confirmation.value = "";
      passwordDone.value = true;
      await sessions.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "CURRENT_PASSWORD_INVALID") {
        fields.set("currentPassword", problemMessage(apiError.code));
        document.getElementById("current-password")?.focus();
      } else if (apiError.code === "VALIDATION_ERROR") {
        await fields.apply(apiError);
      } else if (apiError.status === 429) {
        countdown.start(apiError.retryAfterSeconds);
        fields.general.value = "Trop de tentatives.";
      } else {
        fields.general.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
      }
    } finally {
      changing.value = false;
    }
  }

  // --- Sessions -------------------------------------------------------------------------------
  const currentSession = await auth.getSession();
  const sessions = useAsyncData<AuthSessionEntry[]>("account.sessions", () => auth.listSessions(), { server: false });
  const ordered = computed(() =>
    (sessions.data.value ?? []).toSorted((a, b) =>
      a.id === currentSession?.session.id
        ? -1
        : b.id === currentSession?.session.id
          ? 1
          : Date.parse(b.updatedAt) - Date.parse(a.updatedAt)
    )
  );
  const others = computed(() => ordered.value.filter(entry => entry.id !== currentSession?.session.id));
  const revokeTarget = ref<AuthSessionEntry>();
  const revokeOpen = ref(false);
  const revokeAllOpen = ref(false);

  function askRevoke(entry: AuthSessionEntry) {
    revokeTarget.value = entry;
    revokeOpen.value = true;
  }
  async function revokeOne() {
    if (!revokeTarget.value) return;
    await auth.revokeSession(revokeTarget.value.token);
    await sessions.refresh();
    toast.show("Session révoquée.");
  }
  async function revokeOthers() {
    await auth.revokeOtherSessions();
    await sessions.refresh();
    toast.show("Toutes les autres sessions ont été fermées.");
  }
  const isMobile = (ua: string | null) => /Android|iPhone|iPad|Mobile/.test(ua ?? "");
</script>

<template>
  <div class="max-w-3xl">
    <AppPageHeader title="Sécurité" description="Mot de passe, appareils connectés et double authentification." />

    <div class="grid gap-6">
      <AppSection title="Mot de passe">
        <form class="grid max-w-md gap-4" novalidate @submit.prevent="changePassword">
          <UiField id="current-password" label="Mot de passe actuel" :error="fields.errors.value.currentPassword">
            <template #default="{ describedby, invalid }">
              <AppPasswordInput
                id="current-password"
                v-model="current"
                autocomplete="current-password"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
          <UiField id="new-password" label="Nouveau mot de passe" :error="fields.errors.value.newPassword">
            <template #default="{ invalid }">
              <AppPasswordInput
                id="new-password"
                v-model="next"
                autocomplete="new-password"
                :invalid="invalid"
                describedby="change-password-rules"
              />
            </template>
          </UiField>
          <UiField id="confirm-new-password" label="Confirmer le nouveau mot de passe">
            <AppPasswordInput
              id="confirm-new-password"
              v-model="confirmation"
              autocomplete="new-password"
              describedby="change-password-rules"
            />
          </UiField>
          <AppPasswordRules id="change-password-rules" :password="next" :confirmation="confirmation" />
          <UiAlert v-if="fields.general.value" tone="danger" live="alert">
            {{ fields.general.value }}
            <template v-if="countdown.active.value">
              Réessayez dans {{ formatWait(countdown.remaining.value) }}.</template
            >
          </UiAlert>
          <UiAlert v-if="passwordDone" tone="success" live="status" data-testid="password-changed">
            Mot de passe modifié. Vos autres sessions ont été fermées ; cette session reste ouverte.
          </UiAlert>
          <div>
            <UiButton type="submit" :loading="changing" :disabled="countdown.active.value"
              >Changer le mot de passe</UiButton
            >
          </div>
        </form>
      </AppSection>

      <AppSection title="Sessions actives" description="Les navigateurs connectés à votre compte." flush>
        <template #actions>
          <UiButton v-if="others.length > 0" size="sm" variant="danger-soft" @click="revokeAllOpen = true">
            Révoquer toutes les autres
          </UiButton>
        </template>
        <AppTableSkeleton v-if="sessions.pending.value && !sessions.data.value" :rows="2" :columns="3" />
        <AppErrorState
          v-else-if="sessions.error.value"
          :error="sessions.error.value"
          :retry="sessions.refresh"
          compact
        />
        <template v-else>
          <ul class="divide-y divide-line border-t border-line" data-testid="session-list">
            <li v-for="entry in ordered" :key="entry.id" class="flex items-center gap-3 px-4 py-3.5 sm:px-5">
              <span class="flex size-9 shrink-0 items-center justify-center rounded-full bg-surface-2 text-ink-muted">
                <Smartphone v-if="isMobile(entry.userAgent)" class="size-4" aria-hidden="true" />
                <Laptop v-else class="size-4" aria-hidden="true" />
              </span>
              <div class="min-w-0 flex-1">
                <p class="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">
                  {{ describeUserAgent(entry.userAgent) }}
                  <UiBadge v-if="entry.id === currentSession?.session.id" tone="accent">Cette session</UiBadge>
                </p>
                <p class="text-[0.8125rem] text-ink-muted">
                  Ouverte <AppRelativeTime :value="entry.createdAt" />, dernière activité
                  <AppRelativeTime :value="entry.updatedAt" />
                </p>
              </div>
              <UiButton
                v-if="entry.id !== currentSession?.session.id"
                size="sm"
                variant="ghost"
                :aria-label="`Révoquer la session ${describeUserAgent(entry.userAgent)}`"
                @click="askRevoke(entry)"
              >
                Révoquer
              </UiButton>
            </li>
          </ul>
          <p v-if="others.length === 0" class="border-t border-line px-4 py-4 text-sm text-ink-muted sm:px-5">
            Aucune autre session active.
          </p>
        </template>
      </AppSection>

      <AppSection title="Double authentification">
        <div class="flex flex-wrap items-center gap-3">
          <Fingerprint class="size-5 text-ink-subtle" aria-hidden="true" />
          <p class="flex-1 text-sm text-ink">
            Application d'authentification :
            <UiBadge v-if="me" :tone="MFA_STATE[me.mfa.state].tone" class="ml-1">{{
              MFA_STATE[me.mfa.state].label
            }}</UiBadge>
            <span v-if="me?.mfa.enrolledAt" class="ml-1 text-[0.8125rem] text-ink-muted">
              depuis le {{ formatDate(me.mfa.enrolledAt) }}
            </span>
          </p>
          <UiButton as-child size="sm" variant="secondary">
            <NuxtLink to="/account/security/mfa">{{ me?.mfa.state === "verified" ? "Gérer" : "Activer" }}</NuxtLink>
          </UiButton>
        </div>
      </AppSection>
    </div>

    <UiConfirmDialog
      v-model:open="revokeOpen"
      :title="`Révoquer la session ${describeUserAgent(revokeTarget?.userAgent)}`"
      description="Ce navigateur sera déconnecté immédiatement. Il faudra se reconnecter pour l'utiliser."
      confirm-label="Révoquer la session"
      :action="revokeOne"
    />
    <UiConfirmDialog
      v-model:open="revokeAllOpen"
      title="Révoquer toutes les autres sessions"
      :description="`${others.length} autre${others.length > 1 ? 's' : ''} session${others.length > 1 ? 's' : ''} seront déconnectées. Cette session reste ouverte.`"
      confirm-label="Tout révoquer"
      :action="revokeOthers"
    />
  </div>
</template>
