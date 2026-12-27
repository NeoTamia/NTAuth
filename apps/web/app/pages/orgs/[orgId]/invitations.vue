<script setup lang="ts">
  // Invitations (spec 5.4, P3): pending list with relative expiry, invite (owner role offered only to
  // owners), resend (a new invitation replaces the old one), cancel, and a collapsible history.
  import type { Invitation, OrganizationRole } from "@neotamia/ntauth-contracts";
  import { ChevronRight, Mail, MoreHorizontal } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { ofName, ROLE_LABELS, roleOptions } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import type { MenuItem } from "~/lib/ui";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const router = useRouter();
  const orgId = computed(() => String(route.params.orgId));
  const { v1, call } = useApi();
  const toast = useToast();
  const { organization, readOnly, isOwner } = useOrganization(orgId);
  const orgName = computed(() => organization.value?.name ?? "");
  useHead({ title: computed(() => `Invitations · ${orgName.value || "Organisation"}`) });
  const invitationsApi = () => v1.organizations({ orgId: orgId.value }).invitations;

  const pending = useCursorList<Invitation, Record<string, string>>({
    key: `org-invitations:${orgId.value}`,
    filters: {},
    fetchPage: (_filters, cursor) =>
      call(() => invitationsApi().get({ query: { status: "pending", ...(cursor ? { cursor } : {}) } })),
  });

  // History: loaded the first time it is opened.
  const historyOpen = ref(false);
  const history = useAsyncData(
    () => `org-invitations-history:${orgId.value}`,
    async () => {
      const [accepted, cancelled] = await Promise.all([
        call(() => invitationsApi().get({ query: { status: "accepted", limit: 50 } })),
        call(() => invitationsApi().get({ query: { status: "cancelled", limit: 50 } })),
      ]);
      return [...accepted.items, ...cancelled.items].toSorted((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
    },
    { server: false, immediate: false }
  );
  function toggleHistory(event: Event) {
    historyOpen.value = (event.target as HTMLDetailsElement).open;
    if (historyOpen.value && !history.data.value) history.execute();
  }

  // Invite dialog, also opened by `?invite=1` from the member list.
  const inviteOpen = ref(route.query.invite === "1");
  const email = ref("");
  const role = ref<string>("member");
  const inviting = ref(false);
  const fields = useFormErrors({ email: "invite-email", role: "invite-role" });
  watch(inviteOpen, value => {
    if (value) {
      email.value = "";
      role.value = "member";
      fields.clear();
    } else if (route.query.invite) {
      const { invite: _invite, ...query } = route.query;
      router.replace({ query });
    }
  });

  async function createInvitation(input: { email: string; role: OrganizationRole }): Promise<Invitation> {
    return call(() => invitationsApi().post(input));
  }

  async function invite() {
    if (inviting.value) return;
    fields.clear();
    if (!/^\S+@\S+\.\S+$/.test(email.value.trim())) {
      fields.set("email", "Saisissez une adresse email valide.");
      document.getElementById("invite-email")?.focus();
      return;
    }
    inviting.value = true;
    try {
      const invitation = await createInvitation({
        email: email.value.trim().toLowerCase(),
        role: role.value as OrganizationRole,
      });
      inviteOpen.value = false;
      toast.show(`Invitation envoyée à ${invitation.email}.`);
      await pending.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "VALIDATION_ERROR" && apiError.issues.some(issue => /member/i.test(issue.code))) {
        fields.set("email", `Cette personne est déjà membre ${ofName(orgName.value)}.`);
      } else if (apiError.code === "VALIDATION_ERROR") {
        await fields.apply(apiError);
      } else {
        fields.general.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
      }
    } finally {
      inviting.value = false;
    }
  }

  const cancelTarget = ref<Invitation>();
  const cancelOpen = ref(false);
  const resending = ref<string>();

  async function resend(invitation: Invitation) {
    resending.value = invitation.id;
    try {
      await createInvitation({ email: invitation.email, role: invitation.role });
      toast.show(`Nouvelle invitation envoyée à ${invitation.email}. L'ancien lien ne fonctionne plus.`);
      await pending.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      toast.show(apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code), "danger");
    } finally {
      resending.value = undefined;
    }
  }

  async function cancelInvitation() {
    const target = cancelTarget.value;
    if (!target) return;
    await call(() => v1.invitations({ invitationId: target.id }).delete());
    toast.show(`Invitation de ${target.email} annulée.`);
    await pending.refresh();
  }

  function actions(invitation: Invitation): MenuItem[] {
    return [
      { label: "Relancer", onSelect: () => resend(invitation), disabled: resending.value === invitation.id },
      {
        label: "Annuler l'invitation",
        tone: "danger",
        separatorBefore: true,
        onSelect: () => {
          cancelTarget.value = invitation;
          cancelOpen.value = true;
        },
      },
    ];
  }

  const options = computed(() => roleOptions(isOwner.value));
  const statusLabel: Record<Invitation["status"], string> = {
    pending: "En attente",
    accepted: "Acceptée",
    cancelled: "Annulée",
  };
</script>

<template>
  <OrgFrame
    :org-id="orgId"
    title="Invitations"
    description="Une invitation est valable 72 heures et ne sert qu'une fois. La relancer envoie un nouveau lien."
  >
    <template #actions>
      <UiButton v-if="!readOnly" @click="inviteOpen = true"><Mail aria-hidden="true" />Inviter</UiButton>
    </template>

    <div class="rounded-xl border border-line bg-surface">
      <AppTableSkeleton v-if="pending.pending.value && pending.items.value.length === 0" :rows="3" />
      <AppErrorState v-else-if="pending.error.value" :error="pending.error.value" :retry="pending.refresh" compact />
      <AppEmptyState
        v-else-if="pending.items.value.length === 0"
        :icon="Mail"
        title="Aucune invitation en attente."
        description="Les personnes invitées reçoivent un lien par email pour créer leur compte ou rejoindre l'organisation."
      >
        <UiButton v-if="!readOnly" size="sm" @click="inviteOpen = true">Inviter un membre</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="invitation-table">
          <thead>
            <tr>
              <th scope="col">Email</th>
              <th scope="col">Rôle</th>
              <th scope="col" class="max-md:hidden">Invité par</th>
              <th scope="col">Expiration</th>
              <th scope="col"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="invitation in pending.items.value" :key="invitation.id">
              <td class="max-w-64 truncate font-medium">{{ invitation.email }}</td>
              <td class="whitespace-nowrap">{{ ROLE_LABELS[invitation.role] }}</td>
              <td class="text-ink-muted max-md:hidden">{{ invitation.invitedBy.name }}</td>
              <td class="whitespace-nowrap">
                <UiBadge v-if="invitation.expired" tone="warning">Expirée</UiBadge>
                <span v-else class="text-ink-muted"><AppRelativeTime :value="invitation.expiresAt" /></span>
              </td>
              <td class="w-12">
                <div v-if="!readOnly" class="flex justify-end">
                  <UiMenu :items="actions(invitation)">
                    <UiButton
                      variant="ghost"
                      size="icon-sm"
                      :loading="resending === invitation.id"
                      :aria-label="`Actions pour l'invitation de ${invitation.email}`"
                    >
                      <MoreHorizontal aria-hidden="true" />
                    </UiButton>
                  </UiMenu>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <AppLoadMore
      :has-more="Boolean(pending.nextCursor.value)"
      :loading="pending.loadingMore.value"
      :error="pending.moreError.value"
      :count="pending.items.value.length"
      @more="pending.loadMore"
    />

    <details class="group mt-2 rounded-xl border border-line bg-surface" @toggle="toggleHistory">
      <summary
        class="flex cursor-pointer list-none items-center gap-2 rounded-xl px-4 py-3.5 text-sm font-medium text-ink hover:bg-surface-2 sm:px-5 [&::-webkit-details-marker]:hidden"
      >
        <ChevronRight class="size-4 text-ink-subtle transition-transform group-open:rotate-90" aria-hidden="true" />
        Historique (acceptées et annulées)
      </summary>
      <div class="border-t border-line">
        <AppErrorState v-if="history.error.value" :error="history.error.value" :retry="history.refresh" compact />
        <AppTableSkeleton v-else-if="!history.data.value" :rows="2" :columns="3" />
        <p v-else-if="history.data.value.length === 0" class="px-4 py-4 text-sm text-ink-muted sm:px-5">
          Aucune invitation acceptée ou annulée.
        </p>
        <div v-else class="overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Email</th>
                <th scope="col">Rôle</th>
                <th scope="col">État</th>
                <th scope="col" class="max-sm:hidden">Envoyée</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="invitation in history.data.value" :key="invitation.id">
                <td class="max-w-64 truncate">{{ invitation.email }}</td>
                <td>{{ ROLE_LABELS[invitation.role] }}</td>
                <td>
                  <UiBadge :tone="invitation.status === 'accepted' ? 'success' : 'neutral'">
                    {{ statusLabel[invitation.status] }}
                  </UiBadge>
                </td>
                <td class="text-ink-muted max-sm:hidden"><AppRelativeTime :value="invitation.createdAt" /></td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </details>

    <UiDialog
      v-model:open="inviteOpen"
      :title="`Inviter dans ${orgName}`"
      description="La personne reçoit un lien valable 72 heures pour créer son compte ou rejoindre l'organisation."
    >
      <form id="invite-form" class="grid gap-4" novalidate @submit.prevent="invite">
        <UiField id="invite-email" label="Email" :error="fields.errors.value.email">
          <template #default="{ describedby, invalid }">
            <UiInput
              id="invite-email"
              v-model="email"
              type="email"
              inputmode="email"
              autocomplete="off"
              autocapitalize="off"
              :spellcheck="false"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
        <UiField
          id="invite-role"
          label="Rôle"
          :hint="isOwner ? undefined : 'Seul un propriétaire peut inviter un autre propriétaire.'"
          :error="fields.errors.value.role"
        >
          <template #default="{ describedby, invalid }">
            <UiSelect
              id="invite-role"
              v-model="role"
              :options="options"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
        <UiAlert
          v-if="fields.general.value && Object.keys(fields.errors.value).length === 0"
          tone="danger"
          live="alert"
        >
          {{ fields.general.value }}
        </UiAlert>
      </form>
      <template #footer>
        <UiButton variant="secondary" :disabled="inviting" @click="inviteOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="invite-form" :loading="inviting">Envoyer l'invitation</UiButton>
      </template>
    </UiDialog>

    <UiConfirmDialog
      v-model:open="cancelOpen"
      :title="`Annuler l'invitation de ${cancelTarget?.email ?? ''}`"
      :description="`Le lien envoyé ne permettra plus de rejoindre ${orgName}. Vous pourrez inviter à nouveau cette adresse.`"
      confirm-label="Annuler l'invitation"
      :action="cancelInvitation"
    />
  </OrgFrame>
</template>
