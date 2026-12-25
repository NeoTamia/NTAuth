<script setup lang="ts">
  // Organization of the authorization (P7 steps 4 and 5, D10). The signed request is passed on as
  // received; the server revalidates eligibility, records the context and returns the next URL.
  import type { AuthorizationContext } from "@neotamia/ntauth-contracts";
  import { Building2, Check } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { ROLE_LABELS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import { leaveTo, oauthQueryExpired, signedOAuthQuery, useRawQuery } from "~/lib/oauth";
  import { cn } from "~/lib/utils";

  definePageMeta({ layout: "public" });
  useHead({ title: "Choisir une organisation" });

  const { v1, call } = useApi();
  const auth = useAuthSession();
  const raw = useRawQuery();
  const oauthQuery = signedOAuthQuery(raw);
  const expired = ref(!oauthQuery || oauthQueryExpired(raw));

  const context = ref<AuthorizationContext | null>(null);
  const loadError = ref<unknown>();
  const loading = ref(true);
  const selected = ref<string>("");
  const busy = ref(false);
  const leaving = ref(false);
  const error = ref("");
  const notice = ref("");

  function isExpiry(failure: unknown): boolean {
    const apiError = asApiError(failure);
    return apiError.status === 400 && apiError.code !== "ORGANIZATION_CONTEXT_INVALID";
  }

  async function load() {
    if (!oauthQuery || expired.value) return;
    loading.value = true;
    loadError.value = undefined;
    try {
      context.value = await call(() => v1.oauth["authorization-context"].post({ oauthQuery }));
      const ids = context.value.organizations.map(org => org.id);
      selected.value =
        context.value.preselectedOrganizationId && ids.includes(context.value.preselectedOrganizationId)
          ? context.value.preselectedOrganizationId
          : ids.length === 1
            ? (ids[0] as string)
            : ids.includes(selected.value)
              ? selected.value
              : "";
      // D10: a single eligible organization is selected automatically.
      if (ids.length === 1) await submit();
    } catch (failure) {
      if (isExpiry(failure)) expired.value = true;
      else loadError.value = failure;
    } finally {
      loading.value = false;
    }
  }

  onMounted(load);

  async function submit() {
    if (!oauthQuery || !selected.value || busy.value) return;
    busy.value = true;
    error.value = "";
    try {
      const next = await call(() =>
        v1.oauth["organization-selection"].post({ oauthQuery, organizationId: selected.value })
      );
      leaving.value = true;
      await leaveTo(next.redirectTo);
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "ORGANIZATION_CONTEXT_INVALID") {
        notice.value = problemMessage(apiError.code) + " La liste a été mise à jour.";
        busy.value = false;
        await load();
        return;
      }
      if (isExpiry(failure)) expired.value = true;
      else error.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      busy.value = false;
    }
  }

  async function backToClient() {
    if (!oauthQuery || busy.value) return;
    busy.value = true;
    try {
      const url = await auth.consent({ accept: false, oauthQuery });
      leaving.value = true;
      await leaveTo(url);
    } catch (failure) {
      if (isExpiry(failure)) expired.value = true;
      else error.value = GENERIC_ERROR_MESSAGE;
    } finally {
      busy.value = false;
    }
  }

  const single = computed(() => context.value?.organizations.length === 1);
</script>

<template>
  <OauthExpiredRequest v-if="expired" />

  <div v-else-if="loading || (single && !error)" class="grid gap-3" aria-busy="true" data-testid="org-loading">
    <p class="sr-only" role="status">
      {{ single ? `Connexion avec ${context?.organizations[0]?.name}…` : "Chargement de vos organisations…" }}
    </p>
    <UiSkeleton class="h-16 w-full rounded-xl" />
    <UiSkeleton class="mt-2 h-7 w-3/4" />
    <UiSkeleton class="h-14 w-full" />
    <UiSkeleton class="h-14 w-full" />
  </div>

  <AppErrorState v-else-if="loadError" :error="loadError" :retry="load" compact />

  <section v-else-if="context">
    <div class="mb-6 rounded-xl border border-line bg-surface-2 p-3.5">
      <OauthClientBadge :client="context.client" />
    </div>

    <template v-if="context.organizations.length === 0">
      <div data-testid="no-eligible-organization">
        <div class="mb-4 flex size-10 items-center justify-center rounded-full bg-surface-2 text-ink-muted">
          <Building2 class="size-5" aria-hidden="true" />
        </div>
        <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Aucune organisation disponible</h1>
        <p class="mt-2 text-sm leading-6 text-ink-muted">
          Aucune de vos organisations n'a accès à {{ context.client.name }}. Demandez un accès à un administrateur.
        </p>
        <UiAlert v-if="error" tone="danger" live="alert" class="mt-4">{{ error }}</UiAlert>
        <UiButton size="lg" variant="secondary" class="mt-6 w-full" :loading="busy || leaving" @click="backToClient">
          Revenir à l'application
        </UiButton>
      </div>
    </template>

    <form v-else novalidate @submit.prevent="submit">
      <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Choisissez une organisation</h1>
      <p class="mt-1.5 text-sm leading-6 text-ink-muted">
        {{ context.client.name }} fonctionnera dans l'organisation choisie, avec les accès qu'elle vous donne.
      </p>
      <UiAlert v-if="notice" tone="info" live="status" class="mt-4">{{ notice }}</UiAlert>
      <fieldset class="mt-5">
        <legend class="sr-only">Organisations</legend>
        <div class="grid gap-2">
          <label
            v-for="org in context.organizations"
            :key="org.id"
            :class="
              cn(
                'flex cursor-pointer items-center gap-3 rounded-lg border px-3.5 py-3 transition-[border-color,background-color] duration-150',
                'has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent',
                selected === org.id
                  ? 'border-accent bg-accent-soft'
                  : 'border-line-strong bg-surface hover:bg-surface-2'
              )
            "
          >
            <input v-model="selected" type="radio" name="organization" :value="org.id" class="sr-only" />
            <span
              class="flex size-9 shrink-0 items-center justify-center rounded-md bg-surface-3 text-sm font-semibold text-ink-muted"
              aria-hidden="true"
            >
              {{ org.name.slice(0, 1).toUpperCase() }}
            </span>
            <span class="min-w-0 flex-1">
              <span class="block truncate text-sm font-medium text-ink">{{ org.name }}</span>
              <span class="block truncate text-[0.8125rem] text-ink-muted">{{ ROLE_LABELS[org.role] }}</span>
            </span>
            <Check v-if="selected === org.id" class="size-4 shrink-0 text-accent-ink" aria-hidden="true" />
          </label>
        </div>
      </fieldset>
      <UiAlert v-if="error" tone="danger" live="alert" class="mt-4">{{ error }}</UiAlert>
      <UiButton type="submit" size="lg" class="mt-6 w-full" :loading="busy || leaving" :disabled="!selected">
        Continuer
      </UiButton>
      <UiButton type="button" variant="ghost" class="mt-2 w-full" :disabled="busy || leaving" @click="backToClient">
        Annuler et revenir à l'application
      </UiButton>
    </form>
  </section>
</template>
