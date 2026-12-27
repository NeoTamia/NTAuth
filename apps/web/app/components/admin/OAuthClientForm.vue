<script setup lang="ts">
  // Fields of an OAuth client (spec 5.5). Creation adds the identity (identifier, type, service);
  // editing changes the rest. Redirect URIs are one per line and checked line by line.
  import type { OAuthClient, OAuthScope, Service } from "@neotamia/ntauth-contracts";
  import { asApiError } from "~/lib/api-error";
  import type { CreatedOAuthClient } from "~/lib/api/contract";
  import { SCOPE_LABELS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import { lines, uriProblems } from "~/lib/oauth-client-form";
  import { cn } from "~/lib/utils";

  const props = defineProps<{ formId: string; client?: OAuthClient }>();
  const emit = defineEmits<{ saved: [client: CreatedOAuthClient]; busy: [value: boolean] }>();
  const { v1, call } = useApi();

  const creating = computed(() => !props.client);
  const clientId = ref("");
  const type = ref<"public" | "confidential" | "">("");
  const service = ref("");
  const name = ref(props.client?.name ?? "");
  const redirectUris = ref(props.client?.redirectUris.join("\n") ?? "");
  const logoutUris = ref(props.client?.postLogoutRedirectUris.join("\n") ?? "");
  const scopes = ref<string[]>(props.client ? [...props.client.scopes] : ["openid"]);
  const skipConsent = ref(props.client?.skipConsent ?? false);
  const uri = ref(props.client?.uri ?? "");
  const errors = ref<Record<string, string>>({});
  const general = ref("");

  const services = useAsyncData<Service[]>(
    "oauth-client-form.services",
    async () => (await call(() => v1.services.get({ query: { limit: 100 } }))).items,
    {
      server: false,
    }
  );
  const serviceOptions = computed(() =>
    (services.data.value ?? []).map(entry => ({
      value: entry.key,
      label: `${entry.name} (${entry.key})`,
      disabled: entry.status !== "active",
    }))
  );
  const allScopes = Object.keys(SCOPE_LABELS) as OAuthScope[];

  const redirectProblems = computed(() => uriProblems(redirectUris.value));
  const logoutProblems = computed(() => uriProblems(logoutUris.value));
  const describeLines = (problems: { line: number; message: string }[]) =>
    problems.map(problem => `Ligne ${problem.line} : ${problem.message}`).join(" ");

  function validate(): boolean {
    const next: Record<string, string> = {};
    if (creating.value) {
      if (!/^[a-z][a-z0-9-]{1,62}$/.test(clientId.value))
        next.clientId = "Lettres minuscules, chiffres et tirets, en commençant par une lettre (2 à 63).";
      if (!type.value) next.type = "Choisissez explicitement le type du client.";
      if (!service.value) next.service = "Choisissez le service du client.";
    }
    if (!name.value.trim()) next.name = "Indiquez le nom affiché aux utilisateurs.";
    if (lines(redirectUris.value).length === 0) next.redirectUris = "Au moins une adresse de retour est nécessaire.";
    else if (redirectProblems.value.length) next.redirectUris = describeLines(redirectProblems.value);
    if (logoutProblems.value.length) next.logoutUris = describeLines(logoutProblems.value);
    if (scopes.value.length === 0) next.scopes = "Choisissez au moins un scope.";
    if (uri.value.trim() && !URL.canParse(uri.value.trim())) next.uri = "Adresse absolue attendue.";
    errors.value = next;
    const first = Object.keys(next)[0];
    if (first) document.getElementById(`client-${first}`)?.focus();
    return !first;
  }

  /** Server issues such as `/redirectUris/2` point at the third line. */
  function applyServerIssues(issues: readonly { path: string; code: string }[]) {
    const next: Record<string, string> = {};
    for (const issue of issues) {
      const match = /\/(redirectUris|postLogoutRedirectUris)\/(\d+)/.exec(issue.path);
      if (match) {
        const field = match[1] === "redirectUris" ? "redirectUris" : "logoutUris";
        const line = Number(match[2]) + 1;
        next[field] =
          `${next[field] ? `${next[field]} ` : ""}Ligne ${line} : adresse refusée par le serveur (HTTPS, adresse exacte, sans fragment).`;
        continue;
      }
      const field = issue.path.replace(/^\//, "").split("/")[0] ?? "";
      if (field) next[field === "postLogoutRedirectUris" ? "logoutUris" : field] = "Valeur refusée par le serveur.";
    }
    errors.value = next;
  }

  async function submit() {
    general.value = "";
    if (!validate()) return;
    emit("busy", true);
    try {
      const common = {
        name: name.value.trim(),
        redirectUris: lines(redirectUris.value),
        postLogoutRedirectUris: lines(logoutUris.value),
        scopes: scopes.value as OAuthScope[],
        skipConsent: skipConsent.value,
        ...(uri.value.trim() ? { uri: uri.value.trim() } : {}),
      };
      const saved: CreatedOAuthClient = props.client
        ? {
            client: await call(() => v1["oauth-clients"]({ clientId: props.client?.clientId as string }).patch(common)),
            clientSecret: null,
          }
        : await call(() =>
            v1["oauth-clients"].post({
              ...common,
              clientId: clientId.value,
              type: type.value as "public" | "confidential",
              service: service.value,
            })
          );
      emit("saved", saved);
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "OAUTH_CLIENT_EXISTS") errors.value = { clientId: problemMessage(apiError.code) };
      else if (apiError.code === "VALIDATION_ERROR" && apiError.issues.length) applyServerIssues(apiError.issues);
      else general.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      emit("busy", false);
    }
  }
</script>

<template>
  <form :id="formId" class="grid gap-5" novalidate @submit.prevent="submit">
    <template v-if="creating">
      <fieldset :aria-describedby="errors.type ? 'client-type-error' : undefined">
        <legend class="mb-1.5 text-sm font-medium text-ink">Type de client</legend>
        <div id="client-type" class="grid gap-2 sm:grid-cols-2" tabindex="-1">
          <label
            v-for="option in [
              {
                value: 'public',
                title: 'Public',
                detail: 'Application sans secret (SPA, mobile, BFF sans stockage sûr). PKCE obligatoire.',
              },
              {
                value: 'confidential',
                title: 'Confidentiel',
                detail: 'Serveur capable de garder un secret. Le secret est affiché une seule fois.',
              },
            ]"
            :key="option.value"
            :class="
              cn(
                'flex cursor-pointer gap-3 rounded-lg border px-3.5 py-3 has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent',
                type === option.value ? 'border-accent bg-accent-soft' : 'border-line-strong hover:bg-surface-2'
              )
            "
          >
            <input
              v-model="type"
              type="radio"
              name="client-type"
              :value="option.value"
              class="mt-1 accent-(--accent)"
            />
            <span>
              <span class="block text-sm font-medium text-ink">{{ option.title }}</span>
              <span class="block text-[0.8125rem] leading-5 text-ink-muted">{{ option.detail }}</span>
            </span>
          </label>
        </div>
        <p
          v-if="errors.type"
          id="client-type-error"
          class="mt-1.5 text-[0.8125rem] font-medium text-danger-ink"
          aria-live="polite"
        >
          {{ errors.type }}
        </p>
      </fieldset>
      <div class="grid gap-4 sm:grid-cols-2">
        <UiField
          id="client-clientId"
          label="Identifiant du client"
          hint="Exemple : ntscout. Définitif."
          :error="errors.clientId"
        >
          <template #default="{ describedby, invalid }">
            <UiInput
              id="client-clientId"
              v-model="clientId"
              class="font-mono"
              maxlength="63"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
        <UiField id="client-service" label="Service" :error="errors.service">
          <template #default="{ describedby, invalid }">
            <UiSelect
              id="client-service"
              v-model="service"
              :options="serviceOptions"
              placeholder="Choisir un service"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
      </div>
    </template>

    <div class="grid gap-4 sm:grid-cols-2">
      <UiField id="client-name" label="Nom affiché" :error="errors.name">
        <template #default="{ describedby, invalid }">
          <UiInput
            id="client-name"
            v-model="name"
            maxlength="160"
            autocomplete="off"
            :invalid="invalid"
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiField id="client-uri" label="Site de l'application" optional :error="errors.uri">
        <template #default="{ describedby, invalid }">
          <UiInput
            id="client-uri"
            v-model="uri"
            type="url"
            maxlength="2048"
            autocomplete="off"
            placeholder="https://"
            :invalid="invalid"
            :describedby="describedby"
          />
        </template>
      </UiField>
    </div>

    <UiField
      id="client-redirectUris"
      label="Adresses de retour (redirect URIs)"
      hint="Une par ligne, comparées à l'identique."
      :error="errors.redirectUris"
    >
      <template #default="{ describedby, invalid }">
        <UiTextarea
          id="client-redirectUris"
          v-model="redirectUris"
          :rows="3"
          class="font-mono text-[0.8125rem]"
          :spellcheck="false"
          :invalid="invalid"
          :describedby="describedby"
        />
      </template>
    </UiField>
    <UiField
      id="client-logoutUris"
      label="Adresses après déconnexion"
      hint="Une par ligne."
      optional
      :error="errors.logoutUris"
    >
      <template #default="{ describedby, invalid }">
        <UiTextarea
          id="client-logoutUris"
          v-model="logoutUris"
          :rows="2"
          class="font-mono text-[0.8125rem]"
          :spellcheck="false"
          :invalid="invalid"
          :describedby="describedby"
        />
      </template>
    </UiField>

    <fieldset :aria-describedby="errors.scopes ? 'client-scopes-error' : undefined">
      <legend class="mb-1.5 text-sm font-medium text-ink">Scopes autorisés</legend>
      <div id="client-scopes" class="grid gap-2 sm:grid-cols-2" tabindex="-1">
        <label
          v-for="scope in allScopes"
          :key="scope"
          class="flex cursor-pointer items-start gap-2.5 rounded-lg border border-line px-3 py-2.5 hover:bg-surface-2"
        >
          <input
            v-model="scopes"
            type="checkbox"
            :value="scope"
            class="mt-0.5 size-4 shrink-0 rounded border-line-strong accent-(--accent)"
          />
          <span class="min-w-0">
            <span class="block font-mono text-[0.8125rem] text-ink">{{ scope }}</span>
            <span class="block text-[0.8125rem] text-ink-muted">{{ SCOPE_LABELS[scope].title }}</span>
          </span>
        </label>
      </div>
      <p
        v-if="errors.scopes"
        id="client-scopes-error"
        class="mt-1.5 text-[0.8125rem] font-medium text-danger-ink"
        aria-live="polite"
      >
        {{ errors.scopes }}
      </p>
    </fieldset>

    <label class="flex cursor-pointer items-start gap-2.5">
      <input
        v-model="skipConsent"
        type="checkbox"
        aria-describedby="client-skip-hint"
        class="mt-0.5 size-4 shrink-0 rounded border-line-strong accent-(--accent)"
      />
      <span>
        <span class="block text-sm font-medium text-ink">Ne pas demander le consentement</span>
        <span id="client-skip-hint" class="block text-[0.8125rem] text-ink-muted"
          >À réserver aux applications internes de confiance.</span
        >
      </span>
    </label>

    <UiAlert v-if="general" tone="danger" live="alert">{{ general }}</UiAlert>
  </form>
</template>
