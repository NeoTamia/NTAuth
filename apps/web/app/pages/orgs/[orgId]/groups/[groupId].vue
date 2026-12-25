<script setup lang="ts">
  // Group page (spec 5.4): rename, members (add organization members, remove), deletion blocked
  // while policies are attached to the group, with the list of those policies.
  import type { Group, Member, Policy } from "@neotamia/ntauth-contracts";
  import { UserPlus, UsersRound } from "@lucide/vue";
  import { ApiError, asApiError } from "~/lib/api-error";
  import type { GroupMember } from "~/lib/api/contract";
  import { formatDate } from "~/lib/format";
  import { ofName } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const groupId = computed(() => String(route.params.groupId));
  const { v1, call } = useApi();
  const toast = useToast();
  const { organization, readOnly } = useOrganization(orgId);
  const notFound = new ApiError({ status: 404, code: "NOT_FOUND" });

  // There is no GET for one group: it comes from the organization's list.
  const group = useAsyncData<Group | null>(
    () => `org-group:${orgId.value}:${groupId.value}`,
    async () => {
      const page = await call(() => v1.organizations({ orgId: orgId.value }).groups.get({ query: { limit: 100 } }));
      return page.items.find(item => item.id === groupId.value) ?? null;
    }
  );
  useHead({ title: computed(() => group.data.value?.name ?? "Groupe") });

  const members = useAsyncData(
    () => `org-group-members:${groupId.value}`,
    () => call(() => v1.groups({ groupId: groupId.value }).members.get({ query: { limit: 100 } })),
    { server: false }
  );

  const attachedPolicies = useAsyncData<Policy[]>(
    () => `org-group-policies:${orgId.value}:${groupId.value}`,
    async () => {
      const page = await call(() => v1.organizations({ orgId: orgId.value }).policies.get({ query: { limit: 100 } }));
      const found = await Promise.all(
        page.items
          .filter(policy => policy.attachmentCount > 0)
          .map(async policy => {
            const attachments = await call(() =>
              v1.policies({ policyId: policy.id }).attachments.get({ query: { limit: 100 } })
            );
            return attachments.items.some(
              item => item.principal.type === "group" && item.principal.groupId === groupId.value
            )
              ? policy
              : null;
          })
      );
      return found.filter((policy): policy is Policy => policy !== null);
    },
    { server: false }
  );

  // Rename.
  const renameOpen = ref(false);
  const newName = ref("");
  const renaming = ref(false);
  const renameError = ref("");
  function openRename() {
    newName.value = group.data.value?.name ?? "";
    renameError.value = "";
    renameOpen.value = true;
  }
  async function rename() {
    if (renaming.value) return;
    if (!newName.value.trim()) {
      renameError.value = "Indiquez le nom du groupe.";
      return;
    }
    renaming.value = true;
    try {
      group.data.value = await call(() => v1.groups({ groupId: groupId.value }).patch({ name: newName.value.trim() }));
      renameOpen.value = false;
      toast.show("Groupe renommé.");
    } catch (failure) {
      const apiError = asApiError(failure);
      renameError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      renaming.value = false;
    }
  }

  // Delete.
  const deleteOpen = ref(false);
  async function deleteGroup() {
    await call(() => v1.groups({ groupId: groupId.value }).delete());
    toast.show(`Groupe ${group.data.value?.name ?? ""} supprimé.`);
    await navigateTo(`/orgs/${orgId.value}/groups`);
  }

  // Add members.
  const addOpen = ref(false);
  const candidates = ref<Member[]>([]);
  const candidatesError = ref<unknown>();
  const selected = ref("");
  const adding = ref(false);
  const addError = ref("");
  async function openAdd() {
    addOpen.value = true;
    selected.value = "";
    addError.value = "";
    candidatesError.value = undefined;
    try {
      const page = await call(() =>
        v1.organizations({ orgId: orgId.value }).members.get({ query: { status: "active", limit: 100 } })
      );
      const inGroup = new Set((members.data.value?.items ?? []).map(item => item.userId));
      candidates.value = page.items.filter(item => !inGroup.has(item.userId));
    } catch (failure) {
      candidatesError.value = failure;
    }
  }
  async function add() {
    if (adding.value || !selected.value) return;
    adding.value = true;
    addError.value = "";
    try {
      await call(() => v1.groups({ groupId: groupId.value }).members({ userId: selected.value }).put({}));
      const added = candidates.value.find(item => item.userId === selected.value);
      addOpen.value = false;
      toast.show(`${added?.name ?? "Le membre"} a été ajouté au groupe.`);
      await members.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      addError.value =
        apiError.code === "PRINCIPAL_INVALID"
          ? "Seul un membre actif de l'organisation peut rejoindre un groupe."
          : apiError.isUnexpected
            ? GENERIC_ERROR_MESSAGE
            : problemMessage(apiError.code);
    } finally {
      adding.value = false;
    }
  }

  // Remove a member.
  const removeTarget = ref<GroupMember>();
  const removeOpen = ref(false);
  async function removeMember() {
    const target = removeTarget.value;
    if (!target) return;
    await call(() => v1.groups({ groupId: groupId.value }).members({ userId: target.userId }).delete());
    toast.show(`${target.name} a été retiré du groupe.`);
    await members.refresh();
  }

  const candidateOptions = computed(() =>
    candidates.value.map(item => ({ value: item.userId, label: `${item.name} (${item.email})` }))
  );
  const blocked = computed(() => (attachedPolicies.data.value?.length ?? 0) > 0);
</script>

<template>
  <OrgFrame :org-id="orgId">
    <AppErrorState v-if="group.error.value" :error="group.error.value" :retry="group.refresh" />
    <div v-else-if="group.pending.value && !group.data.value" class="grid gap-3">
      <UiSkeleton class="h-8 w-56" />
      <UiSkeleton class="h-40 w-full rounded-xl" />
    </div>
    <AppErrorState v-else-if="!group.data.value" :error="notFound" />
    <template v-else>
      <AppPageHeader
        :title="group.data.value.name"
        :description="`Groupe ${organization ? ofName(organization.name) : ''}, créé le ${formatDate(group.data.value.createdAt)}.`"
        :back="{ to: `/orgs/${orgId}/groups`, label: 'Groupes' }"
      >
        <template v-if="!readOnly" #actions>
          <UiButton variant="secondary" @click="openRename">Renommer</UiButton>
          <UiButton variant="danger-soft" @click="deleteOpen = true">Supprimer</UiButton>
        </template>
      </AppPageHeader>

      <div class="grid gap-6">
        <AppSection title="Membres du groupe" flush>
          <template #actions>
            <UiButton v-if="!readOnly" size="sm" variant="secondary" @click="openAdd">
              <UserPlus aria-hidden="true" />Ajouter un membre
            </UiButton>
          </template>
          <div class="border-t border-line">
            <AppErrorState v-if="members.error.value" :error="members.error.value" :retry="members.refresh" compact />
            <AppTableSkeleton v-else-if="!members.data.value" :rows="3" :columns="2" />
            <AppEmptyState
              v-else-if="members.data.value.items.length === 0"
              :icon="UsersRound"
              title="Ce groupe est vide."
              description="Les policies attachées au groupe s'appliquent à chacun de ses membres."
            >
              <UiButton v-if="!readOnly" size="sm" @click="openAdd">Ajouter un membre</UiButton>
            </AppEmptyState>
            <ul v-else class="divide-y divide-line" data-testid="group-members">
              <li
                v-for="member in members.data.value.items"
                :key="member.userId"
                class="flex items-center gap-3 px-4 py-3 sm:px-5"
              >
                <div class="min-w-0 flex-1">
                  <NuxtLink
                    :to="`/orgs/${orgId}/members/${member.userId}`"
                    class="block truncate text-sm font-medium text-ink hover:underline"
                  >
                    {{ member.name || member.email }}
                  </NuxtLink>
                  <span class="block truncate text-[0.8125rem] text-ink-muted">{{ member.email }}</span>
                </div>
                <UiButton
                  v-if="!readOnly"
                  size="sm"
                  variant="ghost"
                  :aria-label="`Retirer ${member.name} du groupe`"
                  @click="
                    removeTarget = member;
                    removeOpen = true;
                  "
                >
                  Retirer
                </UiButton>
              </li>
            </ul>
          </div>
        </AppSection>

        <AppSection title="Policies attachées" description="Elles s'appliquent à chaque membre du groupe.">
          <AppErrorState
            v-if="attachedPolicies.error.value"
            :error="attachedPolicies.error.value"
            :retry="attachedPolicies.refresh"
            compact
          />
          <div v-else-if="!attachedPolicies.data.value" class="grid gap-2">
            <UiSkeleton v-for="row in 2" :key="row" class="h-8" />
          </div>
          <p v-else-if="attachedPolicies.data.value.length === 0" class="text-sm text-ink-muted">
            Aucune policy n'est attachée à ce groupe.
          </p>
          <ul v-else class="-my-1 divide-y divide-line">
            <li
              v-for="policy in attachedPolicies.data.value"
              :key="policy.id"
              class="flex items-center justify-between gap-3 py-2.5 text-sm"
            >
              <NuxtLink :to="`/orgs/${orgId}/policies/${policy.id}`" class="font-medium text-ink hover:underline">
                {{ policy.name }}
              </NuxtLink>
              <span class="font-mono text-xs text-ink-muted">{{ policy.service }}</span>
            </li>
          </ul>
        </AppSection>
      </div>

      <UiDialog v-model:open="renameOpen" title="Renommer le groupe" size="sm">
        <form id="group-rename-form" novalidate @submit.prevent="rename">
          <UiField id="group-new-name" label="Nom du groupe" :error="renameError">
            <template #default="{ describedby, invalid }">
              <UiInput
                id="group-new-name"
                v-model="newName"
                maxlength="160"
                autocomplete="off"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
        </form>
        <template #footer>
          <UiButton variant="secondary" :disabled="renaming" @click="renameOpen = false">Annuler</UiButton>
          <UiButton type="submit" form="group-rename-form" :loading="renaming">Renommer</UiButton>
        </template>
      </UiDialog>

      <UiDialog
        v-if="blocked"
        v-model:open="deleteOpen"
        :title="`Impossible de supprimer ${group.data.value.name}`"
        description="Détachez d'abord ces policies du groupe, depuis la page de chaque policy."
        size="md"
      >
        <ul class="grid gap-1.5 text-sm" data-testid="group-delete-blockers">
          <li v-for="policy in attachedPolicies.data.value" :key="policy.id">
            <NuxtLink :to="`/orgs/${orgId}/policies/${policy.id}`" class="font-medium text-accent-ink hover:underline">
              {{ policy.name }}
            </NuxtLink>
          </li>
        </ul>
        <template #footer>
          <UiButton variant="secondary" @click="deleteOpen = false">Fermer</UiButton>
        </template>
      </UiDialog>
      <UiConfirmDialog
        v-else
        v-model:open="deleteOpen"
        :title="`Supprimer le groupe ${group.data.value.name}`"
        :consequences="[
          'Ses membres restent dans l\'organisation et gardent leurs autres accès.',
          'La suppression est définitive.',
        ]"
        confirm-label="Supprimer le groupe"
        :action="deleteGroup"
      />

      <UiDialog v-model:open="addOpen" :title="`Ajouter un membre à ${group.data.value.name}`" size="md">
        <AppErrorState v-if="candidatesError" :error="candidatesError" compact />
        <p v-else-if="candidates.length === 0" class="text-sm text-ink-muted">
          Tous les membres actifs de l'organisation font déjà partie du groupe.
        </p>
        <form v-else id="group-add-form" novalidate @submit.prevent="add">
          <UiField id="group-add-member" label="Membre de l'organisation" :error="addError">
            <template #default="{ describedby, invalid }">
              <UiSelect
                id="group-add-member"
                v-model="selected"
                :options="candidateOptions"
                placeholder="Choisir un membre"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
        </form>
        <template #footer>
          <UiButton variant="secondary" :disabled="adding" @click="addOpen = false">Annuler</UiButton>
          <UiButton type="submit" form="group-add-form" :loading="adding" :disabled="!selected">Ajouter</UiButton>
        </template>
      </UiDialog>

      <UiConfirmDialog
        v-model:open="removeOpen"
        :title="`Retirer ${removeTarget?.name ?? ''} du groupe ${group.data.value.name}`"
        description="Les policies du groupe ne s'appliquent plus à ce membre. Il reste dans l'organisation."
        confirm-label="Retirer du groupe"
        :action="removeMember"
      />
    </template>
  </OrgFrame>
</template>
