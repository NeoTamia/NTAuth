<script setup lang="ts">
  // Minimal sign-in from the socle (S8). Lot L6 completes 5.2: OAuth client banner, forgot
  // password link, countdown on 429, expired authorization request.
  import { ApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, SIGN_IN_FAILED_MESSAGE, problemMessage } from "~/lib/messages";
  import { hasSignedOAuthQuery, safeRedirect } from "~/lib/redirect";

  definePageMeta({ layout: "public" });
  useHead({ title: "Connexion | NTAuth" });

  const route = useRoute();
  const auth = useAuthSession();
  const email = ref("");
  const password = ref("");
  const error = ref("");
  const busy = ref(false);

  // The signed authorization request travels unchanged, `sig` included (SEC-13, P7 step 2).
  const oauthQuery = computed(() => {
    const search = import.meta.client
      ? window.location.search.slice(1)
      : new URLSearchParams(route.query as Record<string, string>).toString();
    return hasSignedOAuthQuery(search) ? search : undefined;
  });

  if (!oauthQuery.value && (await auth.getSession()))
    await navigateTo(safeRedirect(route.query.redirect), { replace: true });

  async function submit() {
    busy.value = true;
    error.value = "";
    try {
      const result = await auth.signIn({ email: email.value, password: password.value, oauthQuery: oauthQuery.value });
      if (result.redirectTo) await navigateTo(result.redirectTo, { external: true });
      else await navigateTo(safeRedirect(route.query.redirect));
    } catch (failure) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 400 || failure.status === 403)) {
        error.value = SIGN_IN_FAILED_MESSAGE;
      } else if (failure instanceof ApiError && failure.status === 429) {
        error.value = problemMessage("RATE_LIMITED");
      } else {
        error.value = GENERIC_ERROR_MESSAGE;
      }
      password.value = "";
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <section>
    <h1 class="text-2xl font-bold tracking-tight text-slate-950">Connexion</h1>
    <form class="mt-6 space-y-4" novalidate @submit.prevent="submit">
      <div>
        <label for="email" class="block text-sm font-medium text-slate-800">Email</label>
        <UiInput id="email" v-model="email" class="mt-1" type="email" name="email" autocomplete="username" required />
      </div>
      <div>
        <label for="password" class="block text-sm font-medium text-slate-800">Mot de passe</label>
        <UiInput
          id="password"
          v-model="password"
          class="mt-1"
          type="password"
          name="password"
          autocomplete="current-password"
          maxlength="128"
          required
        />
      </div>
      <p v-if="error" class="text-sm text-red-700" role="alert" aria-live="assertive">{{ error }}</p>
      <UiButton type="submit" class="w-full" :disabled="busy">Se connecter</UiButton>
    </form>
  </section>
</template>
