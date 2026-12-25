<script setup lang="ts">
  // Catalogue of a service (spec 5.5): its owner or a platform admin declares the actions and
  // resources policies may use. Identifiers are checked as typed with @neotamia/permissions.
  import type { CatalogEntry, Service } from "@neotamia/ntauth-contracts";
  import { isPolicyIdentifier } from "@neotamia/permissions";
  import { ListPlus } from "@lucide/vue";
  import { ApiError, asApiError } from "~/lib/api-error";
  import type { CatalogQuery } from "~/lib/api/contract";
  import { ACTIVE_STATUS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import type { MenuItem } from "~/lib/ui";

  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const serviceKey = computed(() => String(route.params.serviceKey));
  const { v1, call } = useApi();
  const toast = useToast();
  const { isPlatformAdmin } = useMe();

  // There is no GET by key: the service comes from the list (a handful of services in V1).
  const serviceState = useAsyncData<Service | null>(
    () => `service:${serviceKey.value}`,
    async () => {
      const page = await call(() => v1.services.get({ query: { limit: 100 } }));
      return page.items.find(service => service.key === serviceKey.value) ?? null;
    },
    { watch: [serviceKey] }
  );
  const service = serviceState.data;
  const notFound = new ApiError({ status: 404, code: "NOT_FOUND" });
  useHead({ title: computed(() => (service.value ? `Catalogue ${service.value.name}` : "Catalogue")) });

  const list = useCursorList<CatalogEntry, { kind: string; status: string }>({
    key: `catalog:${serviceKey.value}`,
    filters: { kind: "", status: "" },
    fetchPage: (filters, cursor) =>
      call(() =>
        v1.services({ serviceKey: serviceKey.value }).catalog.get({
          query: compactQuery({
            kind: filters.kind as CatalogQuery["kind"] | "",
            status: filters.status as CatalogQuery["status"] | "",
            cursor,
          }) as CatalogQuery,
        })
      ),
  });

  // --- Create -------------------------------------------------------------------------------
  const kindValue = ref<string>("action");
  const kind = computed<CatalogEntry["kind"]>(() => (kindValue.value === "resource" ? "resource" : "action"));
  const identifier = ref("");
  const description = ref("");
  const creating = ref(false);
  const createError = ref("");
  const touched = ref(false);
  const formatError = computed(() => {
    if (!identifier.value) return "";
    if (!identifier.value.startsWith(`${serviceKey.value}:`))
      return `L'identifiant doit commencer par « ${serviceKey.value}: ».`;
    return isPolicyIdentifier(identifier.value, kind.value, serviceKey.value)
      ? ""
      : kind.value === "action"
        ? "Format attendu : service:segment[:segment...], en minuscules ; « * » seulement en dernier segment."
        : "Format attendu : service:segment[:segment...] ; « * » seulement en dernier segment.";
  });
  const identifierError = computed(() => createError.value || (touched.value ? formatError.value : ""));

  async function create() {
    if (creating.value) return;
    touched.value = true;
    createError.value = "";
    if (!identifier.value) {
      createError.value = "Indiquez l'identifiant.";
      return;
    }
    if (formatError.value) return;
    creating.value = true;
    try {
      await call(() =>
        v1.services({ serviceKey: serviceKey.value }).catalog.post({
          kind: kind.value,
          identifier: identifier.value,
          ...(description.value.trim() ? { description: description.value.trim() } : {}),
        })
      );
      toast.show(`${kind.value === "action" ? "Action" : "Ressource"} ${identifier.value} ajoutée.`);
      identifier.value = "";
      description.value = "";
      touched.value = false;
      await list.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      createError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      creating.value = false;
    }
  }

  // --- Describe and deactivate --------------------------------------------------------------
  const target = ref<CatalogEntry>();
  const describeOpen = ref(false);
  const newDescription = ref("");
  const describeError = ref("");
  const describing = ref(false);
  const statusOpen = ref(false);

  function askDescribe(entry: CatalogEntry) {
    target.value = entry;
    newDescription.value = entry.description ?? "";
    describeError.value = "";
    describeOpen.value = true;
  }

  async function saveDescription() {
    const entry = target.value;
    if (!entry || describing.value) return;
    describing.value = true;
    try {
      await call(() =>
        v1["catalog-entries"]({ entryId: entry.id }).patch({ description: newDescription.value.trim() })
      );
      describeOpen.value = false;
      toast.show("Description enregistrée.");
      await list.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      describeError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      describing.value = false;
    }
  }

  function askStatus(entry: CatalogEntry) {
    target.value = entry;
    statusOpen.value = true;
  }

  async function toggleStatus() {
    const entry = target.value;
    if (!entry) return;
    const status = entry.status === "active" ? "inactive" : "active";
    await call(() => v1["catalog-entries"]({ entryId: entry.id }).patch({ status }));
    toast.show(status === "inactive" ? `${entry.identifier} est désactivée.` : `${entry.identifier} est réactivée.`);
    await list.refresh();
  }

  function menu(entry: CatalogEntry): MenuItem[] {
    return [
      { label: "Modifier la description", onSelect: () => askDescribe(entry) },
      {
        label: entry.status === "active" ? "Désactiver" : "Réactiver",
        tone: entry.status === "active" ? "danger" : undefined,
        separatorBefore: true,
        onSelect: () => askStatus(entry),
      },
    ];
  }

  const kindOptions = [
    { value: "action", label: "Action" },
    { value: "resource", label: "Ressource" },
  ];
  const statusOptions = Object.entries(ACTIVE_STATUS).map(([value, entry]) => ({ value, label: entry.label }));
  const KIND_LABELS: Record<CatalogEntry["kind"], string> = { action: "Action", resource: "Ressource" };
</script>

<template>
  <div class="max-w-5xl">
    <AppErrorState v-if="serviceState.error.value" :error="serviceState.error.value" :retry="serviceState.refresh" />
    <AppErrorState v-else-if="serviceState.data.value === null" :error="notFound" />
    <template v-else>
      <AppPageHeader
        :title="service ? `Catalogue de ${service.name}` : 'Catalogue'"
        description="Les actions et ressources que les policies des organisations peuvent utiliser pour ce service."
        :back="isPlatformAdmin ? { to: '/admin/services', label: 'Services' } : undefined"
      >
        <template v-if="service" #badges>
          <UiBadge :tone="ACTIVE_STATUS[service.status].tone">{{ ACTIVE_STATUS[service.status].label }}</UiBadge>
          <span class="font-mono text-xs text-ink-subtle">{{ service.key }}</span>
        </template>
      </AppPageHeader>
      <p v-if="service" class="-mt-4 mb-6 text-sm text-ink-muted">
        Propriétaire : <span class="text-ink">{{ service.owner.name }}</span>
      </p>

      <AppSection title="Ajouter une entrée" class="mb-6">
        <form class="grid gap-4 md:grid-cols-[10rem_1fr]" novalidate @submit.prevent="create">
          <UiField id="entry-kind" label="Type">
            <UiSelect id="entry-kind" v-model="kindValue" :options="kindOptions" />
          </UiField>
          <UiField
            id="entry-identifier"
            label="Identifiant"
            :hint="kind === 'action' ? `Exemple : ${serviceKey}:report:read` : `Exemple : ${serviceKey}:report:*`"
            :error="identifierError"
          >
            <template #default="{ describedby, invalid }">
              <UiInput
                id="entry-identifier"
                v-model="identifier"
                class="font-mono"
                maxlength="256"
                autocomplete="off"
                autocapitalize="off"
                :spellcheck="false"
                :invalid="invalid"
                :describedby="describedby"
                :placeholder="`${serviceKey}:`"
                @blur="touched = true"
              />
            </template>
          </UiField>
          <UiField id="entry-description" label="Description" optional class="md:col-span-2">
            <template #default="{ describedby }">
              <UiInput
                id="entry-description"
                v-model="description"
                maxlength="500"
                autocomplete="off"
                :describedby="describedby"
              />
            </template>
          </UiField>
          <div class="md:col-span-2">
            <UiButton type="submit" :loading="creating"><ListPlus aria-hidden="true" />Ajouter</UiButton>
          </div>
        </form>
      </AppSection>

      <div class="mb-4 grid gap-3 sm:grid-cols-[12rem_12rem]">
        <div>
          <label for="catalog-kind" class="sr-only">Type</label>
          <UiSelect id="catalog-kind" v-model="list.filters.kind" :options="kindOptions" placeholder="Tous les types" />
        </div>
        <div>
          <label for="catalog-status" class="sr-only">Statut</label>
          <UiSelect
            id="catalog-status"
            v-model="list.filters.status"
            :options="statusOptions"
            placeholder="Tous les statuts"
          />
        </div>
      </div>

      <div class="overflow-hidden rounded-xl border border-line bg-surface">
        <AppErrorState v-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
        <AppTableSkeleton v-else-if="list.pending.value && list.items.value.length === 0" />
        <AppEmptyState
          v-else-if="list.items.value.length === 0"
          :icon="ListPlus"
          :title="list.filtered.value ? 'Aucune entrée ne correspond à ces filtres.' : 'Le catalogue est vide.'"
          :description="
            list.filtered.value
              ? undefined
              : 'Tant qu\'aucune action n\'est déclarée, les organisations ne peuvent pas écrire de policy pour ce service.'
          "
        />
        <div v-else class="overflow-x-auto">
          <table class="data-table" data-testid="catalog-table">
            <thead>
              <tr>
                <th scope="col">Identifiant</th>
                <th scope="col" class="max-sm:hidden">Type</th>
                <th scope="col" class="max-md:hidden">Description</th>
                <th scope="col">Statut</th>
                <th scope="col"><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in list.items.value" :key="entry.id">
                <td class="font-mono text-[0.8125rem] break-all">{{ entry.identifier }}</td>
                <td class="max-sm:hidden">{{ KIND_LABELS[entry.kind] }}</td>
                <td class="text-ink-muted max-md:hidden">{{ entry.description || "Aucune description" }}</td>
                <td>
                  <UiBadge :tone="ACTIVE_STATUS[entry.status].tone">{{ ACTIVE_STATUS[entry.status].label }}</UiBadge>
                </td>
                <td class="w-0 text-right">
                  <UiMenu :items="menu(entry)">
                    <UiButton variant="ghost" size="sm" :aria-label="`Actions pour ${entry.identifier}`"
                      >Actions</UiButton
                    >
                  </UiMenu>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      <AppLoadMore
        :has-more="Boolean(list.nextCursor.value)"
        :loading="list.loadingMore.value"
        :error="list.moreError.value"
        :count="list.items.value.length"
        @more="list.loadMore()"
      />
    </template>

    <UiDialog v-model:open="describeOpen" :title="`Décrire ${target?.identifier ?? ''}`">
      <form id="describe-form" novalidate @submit.prevent="saveDescription">
        <UiField id="new-description" label="Description" :error="describeError">
          <template #default="{ describedby, invalid }">
            <UiTextarea
              id="new-description"
              v-model="newDescription"
              :rows="3"
              :maxlength="500"
              :invalid="invalid"
              :describedby="describedby"
            />
          </template>
        </UiField>
      </form>
      <template #footer>
        <UiButton variant="secondary" :disabled="describing" @click="describeOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="describe-form" :loading="describing">Enregistrer</UiButton>
      </template>
    </UiDialog>

    <UiConfirmDialog
      v-model:open="statusOpen"
      :title="target?.status === 'active' ? `Désactiver ${target?.identifier}` : `Réactiver ${target?.identifier}`"
      :confirm-label="target?.status === 'active' ? 'Désactiver' : 'Réactiver'"
      :tone="target?.status === 'active' ? 'danger' : 'primary'"
      :consequences="
        target?.status === 'active'
          ? [
              'Les nouvelles versions de policy ne pourront plus l\'utiliser.',
              'Les versions déjà enregistrées restent inchangées.',
            ]
          : ['Les policies pourront de nouveau l\'utiliser.']
      "
      :action="toggleStatus"
    />
  </div>
</template>
