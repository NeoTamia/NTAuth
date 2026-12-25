<script setup lang="ts">
  // Policy editor (spec 5.4): document (visual and JSON), version history with diff and rollback,
  // attachments, activation and renaming.
  import type { CatalogEntry, Policy } from "@neotamia/ntauth-contracts";
  import { asApiError } from "~/lib/api-error";
  import { ACTIVE_STATUS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const router = useRouter();
  const orgId = computed(() => String(route.params.orgId));
  const policyId = computed(() => String(route.params.policyId));
  const { v1, call } = useApi();
  const toast = useToast();
  const { organization, readOnly } = useOrganization(orgId);

  const state = useAsyncData(
    () => `policy:${policyId.value}`,
    () => call(() => v1.policies({ policyId: policyId.value }).get()),
    { watch: [policyId] }
  );
  const policy = state.data;
  useHead({ title: computed(() => policy.value?.name ?? "Policy") });

  const catalog = useAsyncData<CatalogEntry[]>(
    () => `policy-catalog:${policy.value?.service ?? "none"}`,
    async () => {
      const key = policy.value?.service;
      if (!key) return [];
      const entries: CatalogEntry[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < 10; page++) {
        // oxlint-disable-next-line no-await-in-loop -- each page needs the cursor of the previous one.
        const result = await call(() =>
          v1.services({ serviceKey: key }).catalog.get({ query: { limit: 100, ...(cursor ? { cursor } : {}) } })
        );
        entries.push(...result.items);
        if (!result.nextCursor) break;
        cursor = result.nextCursor;
      }
      return entries;
    },
    { watch: [() => policy.value?.service] }
  );

  const tabs = [
    { value: "document", label: "Document" },
    { value: "versions", label: "Versions" },
    { value: "attachments", label: "Attachements" },
  ];
  const tab = computed({
    get: () =>
      typeof route.query.tab === "string" && tabs.some(entry => entry.value === route.query.tab)
        ? route.query.tab
        : "document",
    set: value => router.replace({ query: { ...route.query, tab: value === "document" ? undefined : value } }),
  });

  function replacePolicy(next: Policy) {
    policy.value = next;
  }

  // --- Status and name -------------------------------------------------------------------------
  const statusOpen = ref(false);
  async function toggleStatus() {
    if (!policy.value) return;
    const status = policy.value.status === "active" ? "inactive" : "active";
    policy.value = await call(() => v1.policies({ policyId: policyId.value }).patch({ status }));
    toast.show(status === "active" ? "Policy activée." : "Policy désactivée.");
  }

  const renameOpen = ref(false);
  const newName = ref("");
  const renaming = ref(false);
  const renameError = ref("");
  watch(renameOpen, value => {
    if (value) {
      newName.value = policy.value?.name ?? "";
      renameError.value = "";
    }
  });
  async function rename() {
    const name = newName.value.trim();
    if (!name) {
      renameError.value = "Donnez un nom à la policy.";
      return;
    }
    renaming.value = true;
    try {
      policy.value = await call(() => v1.policies({ policyId: policyId.value }).patch({ name }));
      renameOpen.value = false;
      toast.show("Policy renommée.");
    } catch (failure) {
      const apiError = asApiError(failure);
      renameError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      renaming.value = false;
    }
  }
  const organizationName = computed(() => organization.value?.name ?? "l'organisation");
</script>

<template>
  <OrgFrame :org-id="orgId">
    <AppErrorState v-if="state.error.value && !policy" :error="state.error.value" :retry="state.refresh" />
    <div v-else-if="!policy" class="grid gap-3">
      <UiSkeleton class="h-8 w-64" />
      <UiSkeleton class="h-10 w-full" />
      <UiSkeleton class="h-64 w-full rounded-xl" />
    </div>
    <template v-else>
      <AppPageHeader
        :title="policy.name"
        :description="`Service ${policy.service} · version ${policy.currentVersion} · modifiée le ${new Date(policy.updatedAt).toLocaleDateString('fr-FR')}`"
        :back="{ to: `/orgs/${orgId}/policies`, label: 'Policies' }"
      >
        <template #badges>
          <UiBadge :tone="ACTIVE_STATUS[policy.status].tone" data-testid="policy-status">
            {{ policy.status === "active" ? "Active" : "Inactive" }}
          </UiBadge>
        </template>
        <template v-if="!readOnly" #actions>
          <UiButton variant="secondary" @click="renameOpen = true">Renommer</UiButton>
          <UiButton :variant="policy.status === 'active' ? 'danger-soft' : 'primary'" @click="statusOpen = true">
            {{ policy.status === "active" ? "Désactiver" : "Activer" }}
          </UiButton>
        </template>
      </AppPageHeader>

      <UiAlert v-if="policy.status === 'inactive'" tone="info" class="mb-5">
        Cette policy est inactive : elle ne donne ni ne retire aucun droit tant qu'elle n'est pas réactivée.
      </UiAlert>

      <UiTabs v-model="tab" :tabs="tabs" label="Sections de la policy">
        <template #panel-document>
          <UiSkeleton v-if="catalog.pending.value && !catalog.data.value" class="h-64 w-full rounded-xl" />
          <AppErrorState v-else-if="catalog.error.value" :error="catalog.error.value" :retry="catalog.refresh" />
          <PolicyDocumentTab
            v-else
            :policy="policy"
            :catalog="catalog.data.value ?? []"
            :read-only="readOnly"
            @saved="replacePolicy"
          />
        </template>
        <template #panel-versions>
          <PolicyVersionsTab
            :policy="policy"
            :organization-name="organizationName"
            :read-only="readOnly"
            @changed="replacePolicy"
          />
        </template>
        <template #panel-attachments>
          <PolicyAttachmentsTab
            :policy="policy"
            :organization-name="organizationName"
            :read-only="readOnly"
            @changed="state.refresh()"
          />
        </template>
      </UiTabs>

      <UiConfirmDialog
        v-model:open="statusOpen"
        :title="
          policy.status === 'active'
            ? `Désactiver « ${policy.name} » dans ${organizationName}`
            : `Activer « ${policy.name} » dans ${organizationName}`
        "
        :consequences="
          policy.status === 'active'
            ? [
                'Ses droits cessent aussitôt de s\'appliquer aux membres, groupes et rôles attachés.',
                'Ses attachements et ses versions sont conservés.',
              ]
            : ['Ses droits s\'appliquent aussitôt aux membres, groupes et rôles attachés.']
        "
        :confirm-label="policy.status === 'active' ? 'Désactiver' : 'Activer'"
        :tone="policy.status === 'active' ? 'danger' : 'primary'"
        :action="toggleStatus"
      />

      <UiDialog v-model:open="renameOpen" title="Renommer la policy" size="sm">
        <form id="rename-policy" novalidate @submit.prevent="rename">
          <UiField id="rename-policy-name" label="Nom" :error="renameError">
            <template #default="{ describedby, invalid }">
              <UiInput
                id="rename-policy-name"
                v-model="newName"
                maxlength="160"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
        </form>
        <template #footer>
          <UiButton variant="secondary" :disabled="renaming" @click="renameOpen = false">Annuler</UiButton>
          <UiButton type="submit" form="rename-policy" :loading="renaming">Renommer</UiButton>
        </template>
      </UiDialog>
    </template>
  </OrgFrame>
</template>
