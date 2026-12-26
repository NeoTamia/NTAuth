<script setup lang="ts">
  // New policy: service, name and a first document. The proposed starting point is a read policy
  // built from the service catalogue (an action ending in ":read" on a wildcard resource).
  import type { CatalogEntry, PolicyDocumentContract, Service } from "@neotamia/ntauth-contracts";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import { formatDocument, readPolicyExample } from "~/lib/policy-editor";

  const props = defineProps<{ orgId: string; services: readonly Service[]; initialService?: string }>();
  const open = defineModel<boolean>("open", { default: false });
  const { v1, call } = useApi();
  const toast = useToast();

  const service = ref("");
  const name = ref("");
  const catalog = ref<CatalogEntry[]>([]);
  const loadingCatalog = ref(false);
  const busy = ref(false);
  const error = ref("");
  const nameError = ref("");
  const activeServices = computed(() => props.services.filter(entry => entry.status === "active"));

  watch(open, value => {
    if (!value) return;
    service.value = props.initialService ?? activeServices.value[0]?.key ?? "";
    name.value = "";
    error.value = "";
    nameError.value = "";
  });

  watch(service, async key => {
    catalog.value = [];
    if (!key) return;
    loadingCatalog.value = true;
    try {
      const entries: CatalogEntry[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < 10; page++) {
        // oxlint-disable-next-line no-await-in-loop -- each page needs the cursor of the previous one.
        const result = await call(() =>
          v1
            .services({ serviceKey: key })
            .catalog.get({ query: { status: "active", limit: 100, ...(cursor ? { cursor } : {}) } })
        );
        entries.push(...result.items);
        if (!result.nextCursor) break;
        cursor = result.nextCursor;
      }
      if (service.value === key) catalog.value = entries;
    } catch {
      catalog.value = [];
    } finally {
      loadingCatalog.value = false;
    }
  });

  const serviceName = computed(() => props.services.find(entry => entry.key === service.value)?.name ?? service.value);
  const example = computed(() => (service.value ? readPolicyExample(service.value, catalog.value) : undefined));
  watch(example, value => {
    if (value && !name.value) name.value = `Lecture ${serviceName.value}`;
  });

  async function create() {
    if (busy.value || !example.value) return;
    error.value = "";
    nameError.value = "";
    if (!name.value.trim()) {
      nameError.value = "Donnez un nom à la policy.";
      return;
    }
    busy.value = true;
    try {
      const policy = await call(() =>
        v1.organizations({ orgId: props.orgId }).policies.post({
          service: service.value,
          name: name.value.trim(),
          document: example.value as PolicyDocumentContract,
        })
      );
      open.value = false;
      toast.show(`Policy « ${policy.name} » créée.`);
      await navigateTo(`/orgs/${props.orgId}/policies/${policy.id}`);
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "POLICY_NAME_TAKEN") nameError.value = problemMessage(apiError.code);
      else error.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <UiDialog
    v-model:open="open"
    title="Créer une policy"
    description="Elle démarre avec une instruction de lecture, à compléter ensuite dans l'éditeur."
    size="lg"
  >
    <form id="create-policy" class="grid gap-4" novalidate @submit.prevent="create">
      <UiField id="policy-service" label="Service">
        <UiSelect
          id="policy-service"
          v-model="service"
          :options="activeServices.map(entry => ({ value: entry.key, label: entry.name }))"
          :placeholder="activeServices.length ? undefined : 'Aucun service actif'"
        />
      </UiField>
      <UiField id="policy-name" label="Nom" :error="nameError">
        <template #default="{ describedby, invalid }">
          <UiInput id="policy-name" v-model="name" maxlength="160" :invalid="invalid" :describedby="describedby" />
        </template>
      </UiField>
      <div class="grid gap-1.5">
        <p class="text-sm font-medium text-ink">Point de départ</p>
        <UiSkeleton v-if="loadingCatalog" class="h-32 w-full" />
        <UiAlert v-else-if="service && !example" tone="warning">
          Le propriétaire du service doit déclarer des actions et des ressources dans son catalogue avant de créer une
          policy.
        </UiAlert>
        <pre
          v-else-if="example"
          class="max-h-64 overflow-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-xs leading-5 text-ink"
          data-testid="policy-example"
          >{{ formatDocument(example) }}</pre>
      </div>
      <UiAlert v-if="error" tone="danger" live="alert">{{ error }}</UiAlert>
    </form>
    <template #footer>
      <UiButton variant="secondary" :disabled="busy" @click="open = false">Annuler</UiButton>
      <UiButton type="submit" form="create-policy" :loading="busy" :disabled="!example">Créer la policy</UiButton>
    </template>
  </UiDialog>
</template>
