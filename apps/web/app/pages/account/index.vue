<script setup lang="ts">
  // Profile (spec 5.3): editable name, read-only email, organizations and roles, shortcuts to the
  // administration the person has rights to.
  import { ArrowRight, Building2, Layers, Shield } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { MEMBERSHIP_STATUS, ROLE_LABELS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  definePageMeta({ layout: "account", middleware: "auth" });
  useHead({ title: "Mon compte" });

  const { v1, call } = useApi();
  const toast = useToast();
  const session = await useAuthSession().getSession();
  const { me, error, refresh, pending, isPlatformAdmin, administeredOrganizations } = useMe();

  const name = ref("");
  const editing = ref(false);
  const saving = ref(false);
  const nameError = ref("");
  watch(me, value => value && !editing.value && (name.value = value.name), { immediate: true });

  async function saveName() {
    const value = name.value.trim();
    nameError.value = "";
    if (!value) {
      nameError.value = "Indiquez votre nom.";
      return;
    }
    saving.value = true;
    try {
      me.value = await call(() => v1.me.patch({ name: value }));
      editing.value = false;
      toast.show("Nom mis à jour.");
    } catch (failure) {
      const apiError = asApiError(failure);
      nameError.value =
        apiError.code === "VALIDATION_ERROR"
          ? "Ce nom n'est pas valide (160 caractères au plus)."
          : apiError.isUnexpected
            ? GENERIC_ERROR_MESSAGE
            : problemMessage(apiError.code);
    } finally {
      saving.value = false;
    }
  }

  function cancel() {
    editing.value = false;
    name.value = me.value?.name ?? "";
    nameError.value = "";
  }

  const activeMemberships = computed(() => me.value?.memberships.filter(entry => entry.status !== "removed") ?? []);
  const displayName = computed(() => me.value?.name ?? session?.user.name ?? "");
  const displayEmail = computed(() => me.value?.email ?? session?.user.email ?? "");
</script>

<template>
  <div class="max-w-3xl">
    <AppPageHeader
      title="Mon compte"
      description="Les informations de votre compte NTAuth, partagées avec les applications que vous autorisez."
    />

    <div class="grid gap-6">
      <AppSection title="Profil">
        <dl class="grid gap-5">
          <div class="grid gap-1.5 sm:grid-cols-[10rem_1fr] sm:items-start sm:gap-4">
            <dt class="text-sm font-medium text-ink-muted sm:pt-2.5">Nom</dt>
            <dd>
              <form v-if="editing" class="grid gap-2" novalidate @submit.prevent="saveName">
                <label for="profile-name" class="sr-only">Nom</label>
                <UiInput
                  id="profile-name"
                  v-model="name"
                  autocomplete="name"
                  maxlength="160"
                  :invalid="Boolean(nameError)"
                  :describedby="nameError ? 'profile-name-error' : undefined"
                />
                <p v-if="nameError" id="profile-name-error" class="text-[0.8125rem] text-danger-ink" aria-live="polite">
                  {{ nameError }}
                </p>
                <div class="flex gap-2">
                  <UiButton type="submit" size="sm" :loading="saving">Enregistrer</UiButton>
                  <UiButton type="button" size="sm" variant="ghost" :disabled="saving" @click="cancel"
                    >Annuler</UiButton
                  >
                </div>
              </form>
              <div v-else class="flex min-h-10 items-center justify-between gap-3">
                <span class="text-sm text-ink" data-testid="account-name">{{ displayName }}</span>
                <UiButton v-if="me" size="sm" variant="secondary" @click="editing = true">Modifier</UiButton>
              </div>
            </dd>
          </div>
          <div class="grid gap-1.5 sm:grid-cols-[10rem_1fr] sm:items-center sm:gap-4">
            <dt class="text-sm font-medium text-ink-muted">Email</dt>
            <dd class="min-h-10 content-center text-sm break-all text-ink">
              {{ displayEmail }}
              <span class="mt-0.5 block text-[0.8125rem] text-ink-subtle"
                >L'adresse email ne peut pas être modifiée.</span
              >
            </dd>
          </div>
        </dl>
      </AppSection>

      <AppSection
        title="Organisations"
        description="Les organisations dont vous êtes membre et votre rôle dans chacune."
      >
        <AppErrorState v-if="error && !me" :error="error" :retry="refresh" compact />
        <div v-else-if="pending && !me" class="grid gap-3">
          <UiSkeleton v-for="row in 3" :key="row" class="h-10 w-full" />
        </div>
        <AppEmptyState
          v-else-if="activeMemberships.length === 0"
          :icon="Building2"
          title="Vous n'appartenez à aucune organisation active."
          description="Une organisation vous ajoute en vous envoyant une invitation par email."
        />
        <ul v-else class="-my-1 divide-y divide-line">
          <li
            v-for="membership in activeMemberships"
            :key="membership.organizationId"
            class="flex items-center gap-3 py-3"
          >
            <span
              class="flex size-9 shrink-0 items-center justify-center rounded-md bg-surface-2 text-sm font-semibold text-ink-muted"
              aria-hidden="true"
            >
              {{ membership.organizationName.slice(0, 1).toUpperCase() }}
            </span>
            <div class="min-w-0 flex-1">
              <p class="truncate text-sm font-medium text-ink">{{ membership.organizationName }}</p>
              <p class="truncate text-[0.8125rem] text-ink-muted">{{ ROLE_LABELS[membership.role] }}</p>
            </div>
            <UiBadge v-if="membership.status !== 'active'" :tone="MEMBERSHIP_STATUS[membership.status].tone">
              {{ MEMBERSHIP_STATUS[membership.status].label }}
            </UiBadge>
            <UiButton
              v-if="membership.status === 'active' && membership.role !== 'member'"
              as-child
              size="sm"
              variant="ghost"
            >
              <NuxtLink :to="`/orgs/${membership.organizationId}`" :aria-label="`Gérer ${membership.organizationName}`">
                Gérer <ArrowRight aria-hidden="true" />
              </NuxtLink>
            </UiButton>
          </li>
        </ul>
      </AppSection>

      <AppSection
        v-if="isPlatformAdmin || administeredOrganizations.length > 0 || (me?.serviceOwnerOf.length ?? 0) > 0"
        title="Accès rapides"
      >
        <div class="grid gap-2 sm:grid-cols-2">
          <NuxtLink
            v-if="isPlatformAdmin"
            to="/admin"
            class="flex items-center gap-3 rounded-lg border border-line px-3.5 py-3 text-sm hover:bg-surface-2"
          >
            <Shield class="size-4 text-accent-ink" aria-hidden="true" />
            <span class="flex-1 font-medium text-ink">Administration de la plateforme</span>
            <ArrowRight class="size-4 text-ink-subtle" aria-hidden="true" />
          </NuxtLink>
          <NuxtLink
            v-if="administeredOrganizations.length > 0"
            to="/orgs"
            class="flex items-center gap-3 rounded-lg border border-line px-3.5 py-3 text-sm hover:bg-surface-2"
          >
            <Building2 class="size-4 text-accent-ink" aria-hidden="true" />
            <span class="flex-1 font-medium text-ink">Organisations que j'administre</span>
            <ArrowRight class="size-4 text-ink-subtle" aria-hidden="true" />
          </NuxtLink>
          <NuxtLink
            v-for="key in isPlatformAdmin ? [] : (me?.serviceOwnerOf ?? [])"
            :key="key"
            :to="`/services/${key}`"
            class="flex items-center gap-3 rounded-lg border border-line px-3.5 py-3 text-sm hover:bg-surface-2"
          >
            <Layers class="size-4 text-accent-ink" aria-hidden="true" />
            <span class="flex-1 font-medium text-ink">Catalogue de {{ key }}</span>
            <ArrowRight class="size-4 text-ink-subtle" aria-hidden="true" />
          </NuxtLink>
        </div>
      </AppSection>
    </div>
  </div>
</template>
