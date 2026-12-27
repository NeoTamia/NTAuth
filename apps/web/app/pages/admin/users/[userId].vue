<script setup lang="ts">
  // User record (spec 5.5): memberships, sessions, MFA, life cycle and platform role. Every
  // destructive action is confirmed with its target and scope; deletion needs the email typed.
  import type { UserDetail } from "@neotamia/ntauth-contracts";
  import { Building2 } from "@lucide/vue";
  import { formatDateTime } from "~/lib/format";
  import { MEMBERSHIP_STATUS, MFA_STATE, ROLE_LABELS, USER_STATUS } from "~/lib/labels";

  definePageMeta({ layout: "admin", middleware: "auth" });

  const route = useRoute();
  const userId = computed(() => String(route.params.userId));
  const { v1, call } = useApi();
  const toast = useToast();
  const { me } = useMe();
  const state = useAsyncData<UserDetail>(
    () => `admin.user:${userId.value}`,
    () => call(() => v1.users({ userId: userId.value }).get()),
    { watch: [userId] }
  );
  const user = state.data;
  useHead({ title: computed(() => user.value?.name || "Utilisateur") });

  const isSelf = computed(() => me.value?.id === userId.value);
  const isAdmin = computed(() => user.value?.platformRoles.includes("platform_admin") ?? false);
  const deleted = computed(() => user.value?.status === "deleted");

  type Action = "suspend" | "deactivate" | "reactivate" | "delete" | "sessions" | "grant" | "revoke-role" | "mfa";
  const pendingAction = ref<Action | null>(null);
  const confirmOpen = computed({
    get: () => pendingAction.value !== null,
    set: value => {
      if (!value) pendingAction.value = null;
    },
  });

  const label = computed(() => user.value?.name || user.value?.email || "cet utilisateur");
  const dialogs = computed<
    Record<
      Action,
      {
        title: string;
        description?: string;
        confirmLabel: string;
        consequences?: string[];
        tone?: "danger" | "primary";
      }
    >
  >(() => ({
    suspend: {
      title: `Suspendre ${label.value}`,
      confirmLabel: "Suspendre",
      consequences: [
        "Ses sessions et ses jetons de rafraîchissement sont révoqués.",
        "Aucune nouvelle connexion n'est possible tant que le compte reste suspendu.",
      ],
    },
    deactivate: {
      title: `Désactiver ${label.value}`,
      confirmLabel: "Désactiver",
      consequences: ["Ses sessions sont révoquées.", "Le compte peut être réactivé plus tard."],
    },
    reactivate: {
      title: `Réactiver ${label.value}`,
      confirmLabel: "Réactiver",
      tone: "primary",
      description: "Le compte pourra de nouveau se connecter.",
    },
    delete: {
      title: `Supprimer définitivement ${label.value}`,
      confirmLabel: "Supprimer le compte",
      consequences: [
        "L'email et le nom sont anonymisés, les identifiants et les sessions supprimés.",
        "Ses appartenances aux organisations passent à « retiré ».",
        "Cette action est irréversible. La ligne est conservée pour l'audit.",
      ],
    },
    sessions: {
      title: `Révoquer toutes les sessions de ${label.value}`,
      confirmLabel: "Révoquer les sessions",
      consequences: ["Tous ses navigateurs sont déconnectés.", "Ses jetons de rafraîchissement OAuth sont révoqués."],
    },
    grant: {
      title: `Nommer ${label.value} administrateur de la plateforme`,
      confirmLabel: "Attribuer le rôle",
      tone: "primary",
      consequences: [
        "Accès à toute l'administration : utilisateurs, organisations, services, clients OAuth, clés.",
        "La double authentification lui sera demandée avant toute action.",
      ],
    },
    "revoke-role": {
      title: `Retirer le rôle d'administrateur de la plateforme à ${label.value}`,
      confirmLabel: "Retirer le rôle",
      consequences: ["Ses accès à l'administration de la plateforme sont retirés immédiatement."],
    },
    mfa: {
      title: `Réinitialiser la double authentification de ${label.value}`,
      confirmLabel: "Réinitialiser",
      consequences: [
        "Son application d'authentification actuelle cesse de fonctionner.",
        "Un email l'en informe ; il devra enrôler un nouvel appareil.",
      ],
    },
  }));

  let lastAction: Action = "sessions";
  async function runAction(action: Action) {
    lastAction = action;
    const target = v1.users({ userId: userId.value });
    // Failures (LAST_PLATFORM_ADMIN_REQUIRED, SELF_MODIFICATION_FORBIDDEN, USER_TRANSITION_INVALID...)
    // are translated and shown inside the confirmation dialog.
    switch (action) {
      case "suspend":
        await call(() => target.status.patch({ status: "suspended" }));
        break;
      case "deactivate":
        await call(() => target.status.patch({ status: "deactivated" }));
        break;
      case "reactivate":
        await call(() => target.status.patch({ status: "active" }));
        break;
      case "delete":
        await call(() => target.delete());
        break;
      case "sessions":
        await call(() => target.sessions.revoke.post({}));
        break;
      case "grant":
        await call(() => target["platform-roles"]({ role: "platform_admin" }).put({}));
        break;
      case "revoke-role":
        await call(() => target["platform-roles"]({ role: "platform_admin" }).delete());
        break;
      case "mfa":
        await call(() => target.mfa.delete());
        break;
    }
  }

  async function confirmed() {
    const action = lastAction;
    await state.refresh();
    toast.show(
      (
        {
          suspend: "Compte suspendu.",
          deactivate: "Compte désactivé.",
          reactivate: "Compte réactivé.",
          delete: "Compte supprimé et anonymisé.",
          sessions: "Sessions révoquées.",
          grant: "Rôle d'administrateur attribué.",
          "revoke-role": "Rôle d'administrateur retiré.",
          mfa: "Double authentification réinitialisée.",
        } as Record<Action, string>
      )[action]
    );
  }
</script>

<template>
  <div class="max-w-4xl">
    <AppErrorState v-if="state.error.value && !user" :error="state.error.value" :retry="state.refresh" />
    <div v-else-if="!user" class="grid gap-4">
      <UiSkeleton class="h-8 w-64" />
      <UiSkeleton class="h-40 w-full rounded-xl" />
      <UiSkeleton class="h-40 w-full rounded-xl" />
    </div>
    <template v-else>
      <AppPageHeader
        :title="user.name || 'Compte supprimé'"
        :description="user.email"
        :back="{ to: '/admin/users', label: 'Utilisateurs' }"
      >
        <template #badges>
          <UiBadge :tone="USER_STATUS[user.status].tone" data-testid="user-status">{{
            USER_STATUS[user.status].label
          }}</UiBadge>
          <UiBadge v-if="isAdmin" tone="accent">Admin plateforme</UiBadge>
          <UiBadge v-if="isSelf" tone="info">Vous</UiBadge>
        </template>
      </AppPageHeader>

      <UiAlert v-if="isSelf" tone="info" class="mb-6">
        Vous consultez votre propre compte : votre statut, votre rôle plateforme et votre double authentification ne
        peuvent pas être modifiés ici.
      </UiAlert>

      <div class="grid gap-6">
        <AppSection title="Compte">
          <dl class="grid gap-4 text-sm sm:grid-cols-3">
            <div>
              <dt class="text-ink-muted">Créé le</dt>
              <dd class="mt-0.5 text-ink">{{ formatDateTime(user.createdAt) }}</dd>
            </div>
            <div>
              <dt class="text-ink-muted">Statut modifié</dt>
              <dd class="mt-0.5 text-ink">
                {{ user.statusChangedAt ? formatDateTime(user.statusChangedAt) : "Jamais" }}
              </dd>
            </div>
            <div>
              <dt class="text-ink-muted">Sessions actives</dt>
              <dd class="mt-0.5 text-ink tabular-nums" data-testid="user-sessions">{{ user.activeSessionCount }}</dd>
            </div>
          </dl>
          <div v-if="!deleted && !isSelf" class="mt-5 flex flex-wrap gap-2 border-t border-line pt-5">
            <UiButton v-if="user.status !== 'active'" size="sm" @click="pendingAction = 'reactivate'"
              >Réactiver</UiButton
            >
            <UiButton v-if="user.status === 'active'" size="sm" variant="secondary" @click="pendingAction = 'suspend'"
              >Suspendre</UiButton
            >
            <UiButton
              v-if="user.status === 'active'"
              size="sm"
              variant="secondary"
              @click="pendingAction = 'deactivate'"
              >Désactiver</UiButton
            >
            <UiButton
              size="sm"
              variant="secondary"
              :disabled="user.activeSessionCount === 0"
              @click="pendingAction = 'sessions'"
            >
              Révoquer les sessions
            </UiButton>
            <UiButton size="sm" variant="danger-soft" class="sm:ml-auto" @click="pendingAction = 'delete'"
              >Supprimer le compte</UiButton
            >
          </div>
        </AppSection>

        <AppSection title="Rôle plateforme et double authentification">
          <div class="grid gap-4">
            <div class="flex flex-wrap items-center gap-3">
              <p class="min-w-0 flex-1 text-sm text-ink">
                Administrateur de la plateforme :
                <span class="font-medium">{{ isAdmin ? "oui" : "non" }}</span>
              </p>
              <template v-if="!deleted && !isSelf">
                <UiButton v-if="isAdmin" size="sm" variant="danger-soft" @click="pendingAction = 'revoke-role'"
                  >Retirer le rôle</UiButton
                >
                <UiButton
                  v-else-if="user.status === 'active'"
                  size="sm"
                  variant="secondary"
                  @click="pendingAction = 'grant'"
                >
                  Nommer administrateur
                </UiButton>
              </template>
            </div>
            <div class="flex flex-wrap items-center gap-3 border-t border-line pt-4">
              <p class="min-w-0 flex-1 text-sm text-ink">
                Double authentification :
                <UiBadge :tone="MFA_STATE[user.mfaState].tone" class="ml-1">{{
                  MFA_STATE[user.mfaState].label
                }}</UiBadge>
              </p>
              <UiButton
                v-if="!deleted && !isSelf && user.mfaState !== 'not_enrolled'"
                size="sm"
                variant="danger-soft"
                @click="pendingAction = 'mfa'"
              >
                Réinitialiser
              </UiButton>
            </div>
          </div>
        </AppSection>

        <AppSection
          title="Appartenances"
          description="Le nom de chaque organisation n'est pas encore fourni par l'API pour cette vue."
          flush
        >
          <AppEmptyState v-if="user.memberships.length === 0" :icon="Building2" title="Aucune organisation." />
          <div v-else class="overflow-x-auto border-t border-line">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Rôle</th>
                  <th scope="col">Statut</th>
                  <th scope="col" class="max-sm:hidden">Depuis</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="membership in user.memberships" :key="`${membership.role}-${String(membership.joinedAt)}`">
                  <td class="font-medium">{{ ROLE_LABELS[membership.role] }}</td>
                  <td>
                    <UiBadge :tone="MEMBERSHIP_STATUS[membership.status].tone">{{
                      MEMBERSHIP_STATUS[membership.status].label
                    }}</UiBadge>
                  </td>
                  <td class="text-ink-muted max-sm:hidden"><AppRelativeTime :value="membership.joinedAt" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </AppSection>
      </div>

      <UiConfirmDialog
        v-if="pendingAction"
        v-model:open="confirmOpen"
        :title="dialogs[pendingAction].title"
        :description="dialogs[pendingAction].description"
        :confirm-label="dialogs[pendingAction].confirmLabel"
        :consequences="dialogs[pendingAction].consequences"
        :tone="dialogs[pendingAction].tone ?? 'danger'"
        :confirm-text="pendingAction === 'delete' ? user.email : undefined"
        :action="() => runAction(pendingAction as Action)"
        @done="confirmed"
      />
    </template>
  </div>
</template>
