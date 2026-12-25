<script setup lang="ts">
  // Invitation (P3): preview, then a new account (name and password) or, for an existing account,
  // sign-in with the invited address and acceptance. One submission at a time (no double creation).
  import type { InvitationPreview } from "@neotamia/ntauth-contracts";
  import { Building2, CircleCheck } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import {
    forgetInvitationToken,
    keepInvitationToken,
    matchesMaskedEmail,
    takeInvitationToken,
  } from "~/lib/invitation";
  import { ROLE_LABELS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE } from "~/lib/messages";
  import { formatDateTime } from "~/lib/format";
  import type { AuthSession } from "~/composables/useAuthSession";

  definePageMeta({ layout: "public" });
  useHead({ title: "Invitation" });

  const { v1, call } = useApi();
  const auth = useAuthSession();
  const fragment = useFragmentToken();
  const token = ref<string | null>(null);
  const preview = ref<InvitationPreview | null>(null);
  const session = ref<AuthSession | null>(null);
  const state = ref<"loading" | "ready" | "invalid" | "error" | "accepted">("loading");
  const loadError = ref<unknown>();

  const name = ref("");
  const password = ref("");
  const confirmation = ref("");
  const busy = ref(false);
  const formError = ref("");
  const fields = useFormErrors({ name: "invite-name", password: "invite-password" });

  async function load() {
    state.value = "loading";
    token.value = fragment.token.value ?? takeInvitationToken();
    if (!token.value) {
      state.value = "invalid";
      return;
    }
    try {
      const [previewResult, sessionResult] = await Promise.all([
        call(() => v1.invitations.preview.post({ token: token.value as string })),
        auth.getSession(),
      ]);
      preview.value = previewResult;
      session.value = sessionResult;
      state.value = "ready";
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "INVITATION_INVALID" || apiError.status === 400 || apiError.status === 422) {
        forgetInvitationToken();
        state.value = "invalid";
      } else {
        loadError.value = failure;
        state.value = "error";
      }
    }
  }

  watch(fragment.ready, ready => ready && load(), { immediate: true });

  const otherAccount = computed(
    () =>
      Boolean(preview.value?.accountExists && session.value) &&
      !matchesMaskedEmail(session.value?.user.email ?? "", preview.value?.maskedEmail ?? "")
  );
  const newAccountValid = computed(
    () =>
      name.value.trim().length > 0 &&
      password.value.length >= 12 &&
      password.value.length <= 128 &&
      password.value === confirmation.value
  );

  async function accept() {
    if (busy.value || !token.value || !preview.value) return;
    formError.value = "";
    fields.clear();
    if (!preview.value.accountExists && !newAccountValid.value) {
      if (!name.value.trim()) fields.set("name", "Indiquez votre nom.");
      formError.value = "Vérifiez les champs du formulaire.";
      return;
    }
    busy.value = true;
    try {
      await call(() =>
        v1.invitations.accept.post(
          preview.value?.accountExists
            ? { token: token.value as string }
            : { token: token.value as string, name: name.value.trim(), password: password.value }
        )
      );
      forgetInvitationToken();
      password.value = "";
      confirmation.value = "";
      state.value = "accepted";
      await navigateTo(session.value ? "/account" : "/sign-in?invitation=accepted");
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "INVITATION_INVALID") {
        forgetInvitationToken();
        state.value = "invalid";
      } else if (apiError.code === "VALIDATION_ERROR") {
        await fields.apply(apiError);
        formError.value = fields.general.value;
      } else if (apiError.status === 403) {
        formError.value = "Cette invitation est destinée à une autre adresse email que celle de votre session.";
      } else {
        formError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : fields.general.value || GENERIC_ERROR_MESSAGE;
      }
    } finally {
      busy.value = false;
    }
  }

  function signInFirst() {
    if (token.value) keepInvitationToken(token.value);
    return navigateTo("/sign-in?redirect=/invitations/accept");
  }

  async function switchAccount() {
    if (token.value) keepInvitationToken(token.value);
    await auth.signOut().catch(() => undefined);
    await navigateTo("/sign-in?redirect=/invitations/accept");
  }
</script>

<template>
  <div v-if="state === 'loading'" class="grid gap-3" aria-busy="true" aria-label="Chargement de l'invitation">
    <UiSkeleton class="h-16 w-full rounded-xl" />
    <UiSkeleton class="mt-2 h-7 w-2/3" />
    <UiSkeleton class="h-4 w-full" />
    <UiSkeleton class="mt-4 h-11 w-full" />
  </div>

  <section v-else-if="state === 'invalid'" role="alert" data-testid="invitation-invalid">
    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Cette invitation n'est plus valable</h1>
    <p class="mt-2 text-sm leading-6 text-ink-muted">
      Elle a peut-être expiré, été annulée ou déjà été utilisée. Contactez la personne qui vous a invité pour en
      recevoir une nouvelle.
    </p>
  </section>

  <AppErrorState v-else-if="state === 'error'" :error="loadError" :retry="load" compact />

  <section v-else-if="state === 'accepted'" role="status">
    <CircleCheck class="mb-3 size-6 text-success-ink" aria-hidden="true" />
    <h1 class="text-xl font-semibold text-ink">Invitation acceptée</h1>
  </section>

  <section v-else-if="preview">
    <div
      class="mb-6 flex items-center gap-3 rounded-xl border border-line bg-surface-2 p-3.5"
      data-testid="invitation-preview"
    >
      <span
        class="flex size-10 shrink-0 items-center justify-center rounded-lg border border-line bg-surface text-ink-muted"
      >
        <Building2 class="size-5" aria-hidden="true" />
      </span>
      <dl class="min-w-0 text-sm">
        <dt class="sr-only">Organisation</dt>
        <dd class="truncate font-semibold text-ink">{{ preview.organizationName }}</dd>
        <dt class="sr-only">Rôle et destinataire</dt>
        <dd class="truncate text-ink-muted">
          {{ ROLE_LABELS[preview.role] }} · <span class="break-all">{{ preview.maskedEmail }}</span>
        </dd>
      </dl>
    </div>

    <h1 class="text-xl font-semibold tracking-[-0.01em] text-ink">Rejoindre {{ preview.organizationName }}</h1>
    <p class="mt-1.5 text-sm leading-6 text-ink-muted">
      Vous êtes invité comme {{ ROLE_LABELS[preview.role].toLowerCase() }}. L'invitation expire le
      {{ formatDateTime(preview.expiresAt) }}.
    </p>

    <!-- New account: name and password. -->
    <form v-if="!preview.accountExists" class="mt-6 grid gap-4" novalidate @submit.prevent="accept">
      <UiField id="invite-name" label="Votre nom" :error="fields.errors.value.name">
        <template #default="{ describedby, invalid }">
          <UiInput
            id="invite-name"
            v-model="name"
            autocomplete="name"
            maxlength="160"
            :invalid="invalid"
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiField id="invite-password" label="Mot de passe" :error="fields.errors.value.password">
        <template #default="{ invalid }">
          <AppPasswordInput
            id="invite-password"
            v-model="password"
            autocomplete="new-password"
            :invalid="invalid"
            describedby="invite-password-rules"
          />
        </template>
      </UiField>
      <UiField id="invite-confirmation" label="Confirmer le mot de passe">
        <AppPasswordInput
          id="invite-confirmation"
          v-model="confirmation"
          autocomplete="new-password"
          describedby="invite-password-rules"
        />
      </UiField>
      <AppPasswordRules id="invite-password-rules" :password="password" :confirmation="confirmation" />
      <UiAlert v-if="formError" tone="danger" live="alert">{{ formError }}</UiAlert>
      <UiButton type="submit" size="lg" class="w-full" :loading="busy">Créer mon compte et rejoindre</UiButton>
    </form>

    <!-- Existing account, signed in with another address. -->
    <div v-else-if="otherAccount" class="mt-6 grid gap-4">
      <UiAlert tone="warning" title="Vous êtes connecté avec un autre compte">
        Votre session utilise <span class="font-medium break-all">{{ session?.user.email }}</span
        >, mais cette invitation est destinée à <span class="font-medium break-all">{{ preview.maskedEmail }}</span
        >.
      </UiAlert>
      <UiButton size="lg" class="w-full" @click="switchAccount">Se déconnecter et changer de compte</UiButton>
    </div>

    <!-- Existing account, signed in with the invited address. -->
    <div v-else-if="session" class="mt-6 grid gap-4">
      <p class="text-sm text-ink-muted">
        Connecté en tant que <span class="font-medium break-all text-ink">{{ session.user.email }}</span
        >.
      </p>
      <UiAlert v-if="formError" tone="danger" live="alert">{{ formError }}</UiAlert>
      <UiButton size="lg" class="w-full" :loading="busy" @click="accept">Accepter l'invitation</UiButton>
    </div>

    <!-- Existing account, signed out. -->
    <div v-else class="mt-6 grid gap-4">
      <p class="text-sm leading-6 text-ink-muted">
        Un compte NTAuth existe déjà pour cette adresse. Connectez-vous avec
        <span class="font-medium break-all text-ink">{{ preview.maskedEmail }}</span> pour accepter l'invitation.
      </p>
      <UiButton size="lg" class="w-full" @click="signInFirst">Se connecter pour accepter</UiButton>
    </div>
  </section>
</template>
