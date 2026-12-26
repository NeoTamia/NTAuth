<script setup lang="ts">
  // Consent (P7 step 6, D9: once per user, client and organization). The organization chosen at the
  // previous step is recalled (D10); "Autoriser" and "Refuser" both go through Better Auth's
  // oauth2/consent, which answers with the client's registered redirect URI.
  import type { AuthorizationContext } from "@neotamia/ntauth-contracts";
  import { Building2, ShieldCheck } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { scopeLabel } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE } from "~/lib/messages";
  import { isSignedQueryRefusal, leaveTo, oauthQueryExpired, signedOAuthQuery, useRawQuery } from "~/lib/oauth";

  definePageMeta({ layout: "public" });
  useHead({ title: "Autoriser l'accès" });

  const { v1, call } = useApi();
  const auth = useAuthSession();
  const raw = useRawQuery();
  const oauthQuery = signedOAuthQuery(raw);
  const expired = ref(!oauthQuery || oauthQueryExpired(raw));
  const unavailable = ref(false);

  const context = ref<AuthorizationContext | null>(null);
  const loadError = ref<unknown>();
  const loading = ref(true);
  const busy = ref<"accept" | "deny" | null>(null);
  const error = ref("");

  function classify(failure: unknown): boolean {
    const apiError = asApiError(failure);
    if (apiError.status === 404 || apiError.providerCode === "invalid_client") {
      unavailable.value = true;
      return true;
    }
    if (isSignedQueryRefusal(apiError)) {
      expired.value = true;
      return true;
    }
    return false;
  }

  async function load() {
    if (!oauthQuery || expired.value) return;
    loading.value = true;
    loadError.value = undefined;
    try {
      context.value = await call(() => v1.oauth["authorization-context"].post({ oauthQuery }));
      if (!context.value.selectedOrganization) {
        // No validated organization context: the choice must be made again.
        window.location.replace(`/select-organization?${oauthQuery}`);
      }
    } catch (failure) {
      if (!classify(failure)) loadError.value = failure;
    } finally {
      loading.value = false;
    }
  }

  onMounted(load);

  async function decide(accept: boolean) {
    if (!oauthQuery || busy.value) return;
    busy.value = accept ? "accept" : "deny";
    error.value = "";
    try {
      const url = await auth.consent({ accept, oauthQuery });
      await leaveTo(url);
    } catch (failure) {
      if (!classify(failure)) error.value = GENERIC_ERROR_MESSAGE;
      busy.value = null;
    }
  }

  const scopes = computed(() =>
    (context.value?.scopes ?? []).map(entry => ({ scope: entry.scope, ...scopeLabel(entry.scope, entry.description) }))
  );
  const changeOrganizationLink = computed(() => `/select-organization?${oauthQuery ?? ""}`);
</script>

<template>
  <OauthExpiredRequest v-if="expired" />
  <OauthExpiredRequest
    v-else-if="unavailable"
    title="Cette application n'est plus disponible"
    message="Elle a été désactivée entre-temps. Revenez à l'application ou contactez son administrateur."
  />

  <div v-else-if="loading" class="grid gap-3" aria-busy="true">
    <p class="sr-only" role="status">Chargement de la demande d'autorisation…</p>
    <UiSkeleton class="h-14 w-full rounded-xl" />
    <UiSkeleton class="mt-2 h-7 w-3/4" />
    <UiSkeleton class="h-12 w-full" />
    <UiSkeleton class="h-12 w-full" />
    <UiSkeleton class="h-12 w-full" />
  </div>

  <AppErrorState v-else-if="loadError" :error="loadError" :retry="load" compact />

  <section v-else-if="context && context.selectedOrganization" data-testid="consent">
    <OauthClientBadge :client="context.client" size="lg" />
    <h1 class="mt-5 text-xl font-semibold tracking-[-0.01em] text-balance text-ink">
      {{ context.client.name }} demande l'accès à votre compte
    </h1>

    <div class="mt-4 flex items-center gap-2.5 rounded-lg border border-line bg-surface-2 px-3.5 py-2.5 text-sm">
      <Building2 class="size-4 shrink-0 text-ink-subtle" aria-hidden="true" />
      <p class="min-w-0 flex-1 text-ink-muted">
        Organisation :
        <span class="font-medium text-ink" data-testid="consent-organization">{{
          context.selectedOrganization.name
        }}</span>
      </p>
      <NuxtLink
        v-if="context.organizations.length > 1"
        :to="changeOrganizationLink"
        external
        class="shrink-0 rounded-sm text-sm text-accent-ink hover:underline"
        >Changer</NuxtLink
      >
    </div>

    <h2 class="mt-6 text-sm font-medium text-ink">L'application pourra :</h2>
    <ul class="mt-2 divide-y divide-line rounded-lg border border-line" data-testid="consent-scopes">
      <li v-for="item in scopes" :key="item.scope" class="flex gap-3 px-3.5 py-3">
        <ShieldCheck class="mt-0.5 size-4 shrink-0 text-accent-ink" aria-hidden="true" />
        <div class="min-w-0">
          <p class="text-sm font-medium text-ink">{{ item.title }}</p>
          <p class="mt-0.5 text-[0.8125rem] leading-5 text-ink-muted">{{ item.detail }}</p>
        </div>
      </li>
    </ul>

    <p class="mt-4 text-[0.8125rem] leading-5 text-ink-muted">
      Votre accord est mémorisé pour {{ context.client.name }} dans cette organisation : il ne vous sera plus demandé.
      Vous pourrez le retirer à tout moment depuis « Applications connectées », dans votre compte.
    </p>

    <UiAlert v-if="error" tone="danger" live="alert" class="mt-4">{{ error }}</UiAlert>

    <div class="mt-6 grid gap-2 sm:grid-cols-2">
      <UiButton
        size="lg"
        variant="secondary"
        :loading="busy === 'deny'"
        :disabled="busy !== null"
        @click="decide(false)"
      >
        Refuser
      </UiButton>
      <UiButton size="lg" :loading="busy === 'accept'" :disabled="busy !== null" @click="decide(true)"
        >Autoriser</UiButton
      >
    </div>
  </section>
</template>
