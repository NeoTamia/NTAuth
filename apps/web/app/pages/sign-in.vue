<script setup lang="ts">
  // Sign-in (spec 5.2, P7 step 2). With a signed OAuth request in the query, the page shows the
  // client, passes the request on unchanged in `oauth_query` and follows the URL Better Auth returns.
  // Without one, it goes to a validated relative `redirect`, or /account.
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, SIGN_IN_FAILED_MESSAGE } from "~/lib/messages";
  import { leaveTo, oauthClientId, oauthQueryExpired, signedOAuthQuery, useRawQuery } from "~/lib/oauth";
  import { safeRedirect } from "~/lib/redirect";

  definePageMeta({ layout: "public" });
  useHead({ title: "Connexion" });

  const route = useRoute();
  const auth = useAuthSession();
  const { v1, call } = useApi();
  const raw = useRawQuery();
  // The signed authorization request travels unchanged, `sig` included (SEC-13, P7 step 2).
  const oauthQuery = signedOAuthQuery(raw);
  const expired = ref(oauthQuery ? oauthQueryExpired(raw) : false);
  const clientId = oauthQuery ? oauthClientId(raw) : undefined;

  const { data: client, error: clientError } = await useAsyncData(
    `oauth-client:${clientId ?? "none"}`,
    async () => (clientId ? call(() => v1.oauth.clients({ clientId }).public.get()) : null),
    { server: true }
  );
  const invalidRequest = computed(() => Boolean(oauthQuery) && Boolean(clientError.value));

  if (!oauthQuery && (await auth.getSession())) await navigateTo(safeRedirect(route.query.redirect), { replace: true });

  const email = ref("");
  const password = ref("");
  const error = ref("");
  const requestId = ref<string>();
  const busy = ref(false);
  const countdown = useCountdown();
  const emailInput = ref<{ focus: () => void }>();
  const passwordInput = ref<{ focus: () => void }>();

  const forgotLink = computed(() =>
    email.value ? `/forgot-password?email=${encodeURIComponent(email.value)}` : "/forgot-password"
  );

  async function submit() {
    if (busy.value || countdown.active.value) return;
    error.value = "";
    requestId.value = undefined;
    if (!email.value.trim() || !password.value) {
      error.value = "Saisissez votre email et votre mot de passe.";
      (email.value.trim() ? passwordInput : emailInput).value?.focus();
      return;
    }
    busy.value = true;
    try {
      const result = await auth.signIn({ email: email.value.trim(), password: password.value, oauthQuery });
      // Hard navigation on purpose: the next step may be a client redirect URI on another origin.
      if (result.redirectTo) await leaveTo(result.redirectTo);
      else await navigateTo(safeRedirect(route.query.redirect));
    } catch (failure) {
      const apiError = asApiError(failure);
      if (oauthQuery && apiError.status === 400 && /signature|expired/i.test(apiError.providerCode ?? "")) {
        expired.value = true;
      } else if (apiError.status === 429) {
        countdown.start(apiError.retryAfterSeconds);
        error.value = "Trop de tentatives de connexion.";
      } else if ([400, 401, 403].includes(apiError.status)) {
        // Unknown account, wrong password and suspended account: one message (no enumeration).
        error.value = SIGN_IN_FAILED_MESSAGE;
      } else {
        error.value = GENERIC_ERROR_MESSAGE;
        requestId.value = apiError.requestId;
      }
      password.value = "";
      if (!expired.value) passwordInput.value?.focus();
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <OauthExpiredRequest v-if="expired" />
  <OauthExpiredRequest
    v-else-if="invalidRequest"
    title="Cette demande de connexion n'est pas valide"
    message="Revenez à l'application et relancez la connexion depuis celle-ci."
  />
  <section v-else>
    <div v-if="client" class="mb-6 rounded-xl border border-line bg-surface-2 p-3.5" data-testid="oauth-client-banner">
      <p class="mb-2.5 text-xs font-medium text-ink-muted">Connexion à {{ client.name }}</p>
      <OauthClientBadge :client="client" />
    </div>
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">
      {{ client ? "Connectez-vous avec NTAuth" : "Connexion" }}
    </h1>
    <p class="mt-1.5 text-sm leading-6 text-ink-muted">
      {{ client ? `${client.name} utilisera votre compte NTAuth.` : "Accédez à votre compte NeoTamia." }}
    </p>

    <UiAlert v-if="route.query.invitation === 'accepted'" tone="success" live="status" class="mt-5">
      Invitation acceptée. Connectez-vous pour continuer.
    </UiAlert>
    <form class="mt-6 grid gap-4" novalidate @submit.prevent="submit">
      <UiField id="email" label="Email">
        <template #default="{ describedby }">
          <UiInput
            id="email"
            ref="emailInput"
            v-model="email"
            type="email"
            name="email"
            autocomplete="username"
            inputmode="email"
            autocapitalize="off"
            :spellcheck="false"
            required
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiField id="password" label="Mot de passe">
        <template #default="{ describedby }">
          <AppPasswordInput
            id="password"
            ref="passwordInput"
            v-model="password"
            name="password"
            autocomplete="current-password"
            :describedby="describedby"
          />
          <NuxtLink
            :to="forgotLink"
            class="justify-self-start rounded-sm text-[0.8125rem] text-accent-ink underline-offset-3 hover:underline"
          >
            Mot de passe oublié ?
          </NuxtLink>
        </template>
      </UiField>

      <UiAlert v-if="error" tone="danger" live="alert" data-testid="sign-in-error">
        {{ error }}
        <template v-if="countdown.active.value"> Réessayez dans {{ formatWait(countdown.remaining.value) }}.</template>
        <span v-if="requestId" class="mt-1 block text-xs">
          Référence : <code class="font-mono">{{ requestId }}</code>
        </span>
      </UiAlert>

      <UiButton type="submit" size="lg" class="mt-1 w-full" :loading="busy" :disabled="countdown.active.value">
        Se connecter
      </UiButton>
    </form>
    <p class="mt-6 text-[0.8125rem] leading-5 text-ink-subtle">
      Les comptes NTAuth sont créés sur invitation. Pas encore de compte ? Demandez une invitation à l'administrateur de
      votre organisation.
    </p>
  </section>
</template>
