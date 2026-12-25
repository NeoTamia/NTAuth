<script setup lang="ts">
  // Role change, suspension, reactivation and removal of one member, shared by the member list and
  // the member page. Every destructive action names the target and the organization (spec 5.1).
  import type { Member } from "@neotamia/ntauth-contracts";
  import { MoreHorizontal } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { ofName, ROLE_LABELS, roleOptions } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import type { MenuItem } from "~/lib/ui";

  const props = defineProps<{
    orgId: string;
    orgName: string;
    member: Member;
    /** The actor may manage owners: owner of the organization or platform admin. */
    canManageOwners: boolean;
    disabled?: boolean;
    variant?: "menu" | "buttons";
  }>();
  const emit = defineEmits<{ changed: [member: Member | null] }>();
  const { v1, call } = useApi();
  const toast = useToast();
  const { me } = useMe();

  const isSelf = computed(() => me.value?.id === props.member.userId);
  const protectedOwner = computed(() => props.member.role === "owner" && !props.canManageOwners);
  const actionable = computed(
    () => !isSelf.value && !protectedOwner.value && !props.disabled && props.member.status !== "removed"
  );

  const roleOpen = ref(false);
  const role = ref<string>(props.member.role);
  const roleBusy = ref(false);
  const roleError = ref("");
  const suspendOpen = ref(false);
  const reactivateOpen = ref(false);
  const removeOpen = ref(false);

  const memberApi = () => v1.organizations({ orgId: props.orgId }).members({ userId: props.member.userId });

  function openRole() {
    role.value = props.member.role;
    roleError.value = "";
    roleOpen.value = true;
  }

  async function saveRole() {
    if (role.value === props.member.role) {
      roleOpen.value = false;
      return;
    }
    roleBusy.value = true;
    roleError.value = "";
    try {
      const updated = await call(() => memberApi().patch({ role: role.value as Member["role"] }));
      roleOpen.value = false;
      toast.show(`${props.member.name} est maintenant ${ROLE_LABELS[updated.role].toLowerCase()}.`);
      emit("changed", updated);
    } catch (failure) {
      const apiError = asApiError(failure);
      roleError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      roleBusy.value = false;
    }
  }

  async function setStatus(status: "active" | "suspended") {
    const updated = await call(() => memberApi().patch({ status }));
    toast.show(
      status === "suspended"
        ? `${props.member.name} est suspendu dans ${props.orgName}.`
        : `${props.member.name} est réactivé dans ${props.orgName}.`
    );
    emit("changed", updated);
  }

  async function remove() {
    await call(() => memberApi().delete());
    toast.show(`${props.member.name} a été retiré ${ofName(props.orgName)}.`);
    emit("changed", null);
  }

  const items = computed<MenuItem[]>(() => [
    { label: "Changer le rôle", onSelect: openRole },
    props.member.status === "suspended"
      ? { label: "Réactiver", onSelect: () => (reactivateOpen.value = true) }
      : { label: "Suspendre", onSelect: () => (suspendOpen.value = true) },
    {
      label: `Retirer ${ofName(props.orgName)}`,
      onSelect: () => (removeOpen.value = true),
      tone: "danger",
      separatorBefore: true,
    },
  ]);
  const options = computed(() => roleOptions(props.canManageOwners));
  const suspensionConsequences = computed(() => [
    `Plus aucun jeton ni policy effective pour ${props.orgName} tant que la suspension dure.`,
    "Ses sessions NTAuth restent ouvertes et ses autres organisations ne changent pas.",
    "Vous pourrez réactiver ce membre à tout moment.",
  ]);
  const removalConsequences = computed(() => [
    `Ses accès aux services ${ofName(props.orgName)} sont révoqués.`,
    "Les policies qui lui sont attachées directement sont détachées.",
    `La personne est retirée des groupes ${ofName(props.orgName)}.`,
    "Son compte NTAuth et ses autres organisations ne changent pas.",
  ]);
</script>

<template>
  <div class="flex justify-end">
    <template v-if="actionable">
      <UiMenu v-if="variant !== 'buttons'" :items="items">
        <UiButton variant="ghost" size="icon-sm" :aria-label="`Actions pour ${member.name}`">
          <MoreHorizontal aria-hidden="true" />
        </UiButton>
      </UiMenu>
      <div v-else class="flex flex-wrap gap-2">
        <UiButton size="sm" variant="secondary" @click="openRole">Changer le rôle</UiButton>
        <UiButton v-if="member.status === 'suspended'" size="sm" variant="secondary" @click="reactivateOpen = true">
          Réactiver
        </UiButton>
        <UiButton v-else size="sm" variant="secondary" @click="suspendOpen = true">Suspendre</UiButton>
        <UiButton size="sm" variant="danger-soft" @click="removeOpen = true">Retirer {{ ofName(orgName) }}</UiButton>
      </div>
    </template>
    <span v-else-if="isSelf" class="text-xs text-ink-subtle">Vous</span>

    <UiDialog
      v-model:open="roleOpen"
      :title="`Changer le rôle de ${member.name}`"
      :description="`Rôle dans ${orgName}.`"
      size="sm"
    >
      <form id="member-role-form" novalidate @submit.prevent="saveRole">
        <UiField id="member-role" label="Rôle" :error="roleError">
          <template #default="{ describedby, invalid }">
            <UiSelect
              id="member-role"
              v-model="role"
              :options="options"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
        <p class="mt-3 text-[0.8125rem] leading-5 text-ink-muted">
          Un administrateur gère les membres, les accès et les policies. Seul un propriétaire gère les autres
          propriétaires.
        </p>
      </form>
      <template #footer>
        <UiButton variant="secondary" :disabled="roleBusy" @click="roleOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="member-role-form" :loading="roleBusy">Enregistrer</UiButton>
      </template>
    </UiDialog>

    <UiConfirmDialog
      v-model:open="suspendOpen"
      :title="`Suspendre ${member.name} dans ${orgName}`"
      confirm-label="Suspendre"
      :consequences="suspensionConsequences"
      :action="() => setStatus('suspended')"
    />
    <UiConfirmDialog
      v-model:open="reactivateOpen"
      :title="`Réactiver ${member.name} dans ${orgName}`"
      description="Ses accès aux services et ses policies redeviennent effectifs."
      confirm-label="Réactiver"
      tone="primary"
      :action="() => setStatus('active')"
    />
    <UiConfirmDialog
      v-model:open="removeOpen"
      :title="`Retirer ${member.name} ${ofName(orgName)}`"
      confirm-label="Retirer"
      :consequences="removalConsequences"
      :action="remove"
    />
  </div>
</template>
