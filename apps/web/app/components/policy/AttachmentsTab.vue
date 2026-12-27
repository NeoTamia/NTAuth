<script setup lang="ts">
  // Attachments of a policy (spec 5.4): to a member, a group or an organization role; detaching
  // names the principal and the organization.
  import type { OrganizationRole, Policy, Principal } from "@neotamia/ntauth-contracts";
  import { Link2 } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import type { Attachment } from "~/lib/api/contract";
  import { ROLE_LABELS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  const props = defineProps<{ policy: Policy; organizationName: string; readOnly: boolean }>();
  const emit = defineEmits<{ changed: [] }>();
  const { v1, call } = useApi();
  const toast = useToast();
  const orgId = computed(() => props.policy.organizationId);

  const attachments = useAsyncData(
    () => `policy-attachments:${props.policy.id}`,
    () => call(() => v1.policies({ policyId: props.policy.id }).attachments.get({ query: { limit: 100 } }))
  );
  const members = useAsyncData(
    () => `policy-attach-members:${orgId.value}`,
    () => call(() => v1.organizations({ orgId: orgId.value }).members.get({ query: { status: "active", limit: 100 } })),
    { server: false, lazy: true }
  );
  const groups = useAsyncData(
    () => `policy-attach-groups:${orgId.value}`,
    () => call(() => v1.organizations({ orgId: orgId.value }).groups.get({ query: { limit: 100 } })),
    { server: false, lazy: true }
  );

  // Plain string for the native select; only the three principal types are offered.
  const kind = ref<string>("role");
  const target = ref("");
  watch(kind, () => (target.value = ""));
  const kindOptions = [
    { value: "role", label: "Un rôle de l'organisation" },
    { value: "group", label: "Un groupe" },
    { value: "user", label: "Un membre" },
  ];
  const targetOptions = computed(() => {
    if (kind.value === "role")
      return (["owner", "admin", "member"] as const).map(role => ({ value: role, label: ROLE_LABELS[role] }));
    if (kind.value === "group")
      return (groups.data.value?.items ?? []).map(group => ({ value: group.id, label: group.name }));
    return (members.data.value?.items ?? []).map(member => ({
      value: member.userId,
      label: `${member.name} (${member.email})`,
    }));
  });
  const targetLabel = computed(
    () => ({ role: "Rôle", group: "Groupe", user: "Membre" })[kind.value as Principal["type"]]
  );

  const attaching = ref(false);
  const attachError = ref("");
  async function attach() {
    if (!target.value || attaching.value) return;
    attachError.value = "";
    attaching.value = true;
    const principal: Principal =
      kind.value === "role"
        ? { type: "role", role: target.value as OrganizationRole }
        : kind.value === "group"
          ? { type: "group", groupId: target.value }
          : { type: "user", userId: target.value };
    try {
      const created = await call(() => v1.policies({ policyId: props.policy.id }).attachments.post({ principal }));
      target.value = "";
      await attachments.refresh();
      toast.show(`Policy attachée : ${created.principalLabel}.`);
      emit("changed");
    } catch (failure) {
      const apiError = asApiError(failure);
      attachError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      attaching.value = false;
    }
  }

  const detachTarget = ref<Attachment>();
  const detachOpen = ref(false);
  function askDetach(attachment: Attachment) {
    detachTarget.value = attachment;
    detachOpen.value = true;
  }
  async function detach() {
    if (!detachTarget.value) return;
    await call(() => v1.attachments({ attachmentId: detachTarget.value?.id as string }).delete());
    await attachments.refresh();
    toast.show("Policy détachée.");
    emit("changed");
  }
  const kindBadge = (principal: Principal) => ({ role: "Rôle", group: "Groupe", user: "Membre" })[principal.type];
</script>

<template>
  <div class="grid gap-6">
    <AppSection
      v-if="!readOnly"
      title="Attacher la policy"
      description="Elle s'applique au principal choisi pour le service de la policy, dans cette organisation."
    >
      <form
        class="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_auto] sm:items-end"
        novalidate
        @submit.prevent="attach"
      >
        <UiField id="attach-kind" label="Attacher à">
          <UiSelect id="attach-kind" v-model="kind" :options="kindOptions" />
        </UiField>
        <UiField :id="`attach-target`" :label="targetLabel">
          <UiSelect id="attach-target" v-model="target" :options="targetOptions" placeholder="Choisir…" />
        </UiField>
        <UiButton type="submit" :loading="attaching" :disabled="!target">Attacher</UiButton>
      </form>
      <UiAlert v-if="attachError" tone="danger" live="alert" class="mt-3">{{ attachError }}</UiAlert>
    </AppSection>

    <AppSection title="Attachements" flush>
      <AppTableSkeleton v-if="attachments.pending.value && !attachments.data.value" :rows="3" :columns="3" />
      <AppErrorState
        v-else-if="attachments.error.value"
        :error="attachments.error.value"
        :retry="attachments.refresh"
        compact
      />
      <AppEmptyState
        v-else-if="(attachments.data.value?.items.length ?? 0) === 0"
        :icon="Link2"
        title="Cette policy n'est attachée à personne"
        description="Tant qu'elle n'est pas attachée à un membre, un groupe ou un rôle, elle ne donne aucun droit."
      />
      <ul v-else class="divide-y divide-line border-t border-line" data-testid="policy-attachments">
        <li
          v-for="attachment in attachments.data.value?.items"
          :key="attachment.id"
          class="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-5"
        >
          <UiBadge>{{ kindBadge(attachment.principal) }}</UiBadge>
          <div class="min-w-0 flex-1">
            <p class="truncate text-sm font-medium text-ink">{{ attachment.principalLabel }}</p>
            <p class="text-[0.8125rem] text-ink-muted">Attachée <AppRelativeTime :value="attachment.createdAt" /></p>
          </div>
          <UiButton
            v-if="!readOnly"
            size="sm"
            variant="ghost"
            :aria-label="`Détacher de ${attachment.principalLabel}`"
            @click="askDetach(attachment)"
          >
            Détacher
          </UiButton>
        </li>
      </ul>
    </AppSection>

    <UiConfirmDialog
      v-model:open="detachOpen"
      :title="`Détacher « ${policy.name} » de ${detachTarget?.principalLabel ?? ''} dans ${organizationName}`"
      :consequences="[
        'Les droits donnés par cette policy à ce principal disparaissent aussitôt.',
        'Les autres attachements de la policy ne changent pas.',
      ]"
      confirm-label="Détacher"
      :action="detach"
    />
  </div>
</template>
