<script setup lang="ts">
  // Services (spec 5.5, platform admin): creation, owner and status. The catalogue of each service
  // is managed on /services/:serviceKey by its owner or a platform admin.
  import type { Service } from "@neotamia/ntauth-contracts";
  import { Layers, Plus } from "@lucide/vue";
  import { asApiError } from "~/lib/api-error";
  import { ACTIVE_STATUS } from "~/lib/labels";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";
  import type { MenuItem } from "~/lib/ui";

  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Services" });

  const { v1, call } = useApi();
  const toast = useToast();
  const list = useCursorList<Service, Record<string, string>>({
    key: "admin.services",
    filters: {},
    fetchPage: (_filters, cursor) => call(() => v1.services.get({ query: compactQuery({ cursor }) })),
  });

  // --- Create -------------------------------------------------------------------------------
  const createOpen = ref(false);
  const key = ref("");
  const name = ref("");
  const ownerUserId = ref("");
  const creating = ref(false);
  const fields = useFormErrors({ key: "service-key", name: "service-name", ownerUserId: "service-owner" });
  const KEY_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;

  watch(createOpen, value => {
    if (value) {
      key.value = "";
      name.value = "";
      ownerUserId.value = "";
      fields.clear();
    }
  });

  async function create() {
    if (creating.value) return;
    fields.clear();
    if (!KEY_PATTERN.test(key.value))
      fields.set("key", "Une lettre minuscule, puis lettres minuscules, chiffres ou tirets (63 au plus).");
    if (!name.value.trim()) fields.set("name", "Indiquez le nom du service.");
    if (!ownerUserId.value) fields.set("ownerUserId", "Choisissez le propriétaire du service.");
    if (Object.keys(fields.errors.value).length > 0) return;
    creating.value = true;
    try {
      const service = await call(() =>
        v1.services.post({ key: key.value, name: name.value.trim(), ownerUserId: ownerUserId.value })
      );
      createOpen.value = false;
      toast.show(`Service ${service.name} créé.`);
      await list.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      if (apiError.code === "SERVICE_KEY_TAKEN") fields.set("key", problemMessage(apiError.code));
      else if (apiError.code === "VALIDATION_ERROR") await fields.apply(apiError);
      else fields.general.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      creating.value = false;
    }
  }

  // --- Owner and status ---------------------------------------------------------------------
  const target = ref<Service>();
  const ownerOpen = ref(false);
  const newOwner = ref("");
  const ownerError = ref("");
  const savingOwner = ref(false);
  const statusOpen = ref(false);

  function askOwner(service: Service) {
    target.value = service;
    newOwner.value = service.owner.userId;
    ownerError.value = "";
    ownerOpen.value = true;
  }

  async function saveOwner() {
    const service = target.value;
    if (!service || savingOwner.value) return;
    if (!newOwner.value) {
      ownerError.value = "Choisissez le nouveau propriétaire.";
      return;
    }
    savingOwner.value = true;
    try {
      await call(() => v1.services({ serviceKey: service.key }).patch({ ownerUserId: newOwner.value }));
      ownerOpen.value = false;
      toast.show(`Propriétaire de ${service.name} modifié.`);
      await list.refresh();
    } catch (failure) {
      const apiError = asApiError(failure);
      ownerError.value = apiError.isUnexpected ? GENERIC_ERROR_MESSAGE : problemMessage(apiError.code);
    } finally {
      savingOwner.value = false;
    }
  }

  function askStatus(service: Service) {
    target.value = service;
    statusOpen.value = true;
  }

  async function toggleStatus() {
    const service = target.value;
    if (!service) return;
    const status = service.status === "active" ? "inactive" : "active";
    await call(() => v1.services({ serviceKey: service.key }).patch({ status }));
    toast.show(status === "inactive" ? `${service.name} est désactivé.` : `${service.name} est réactivé.`);
    await list.refresh();
  }

  function menu(service: Service): MenuItem[] {
    return [
      { label: "Gérer le catalogue", onSelect: () => navigateTo(`/services/${service.key}`) },
      { label: "Changer le propriétaire", onSelect: () => askOwner(service) },
      {
        label: service.status === "active" ? "Désactiver" : "Réactiver",
        tone: service.status === "active" ? "danger" : undefined,
        separatorBefore: true,
        onSelect: () => askStatus(service),
      },
    ];
  }
</script>

<template>
  <div class="max-w-6xl">
    <AppPageHeader
      title="Services"
      description="Les services protégés par NTAuth, leur propriétaire et leur catalogue d'actions et de ressources."
    >
      <template #actions>
        <UiButton @click="createOpen = true"><Plus aria-hidden="true" />Créer un service</UiButton>
      </template>
    </AppPageHeader>

    <div class="overflow-hidden rounded-xl border border-line bg-surface">
      <AppErrorState v-if="list.error.value" :error="list.error.value" :retry="list.refresh" compact />
      <AppTableSkeleton v-else-if="list.pending.value && list.items.value.length === 0" />
      <AppEmptyState
        v-else-if="list.items.value.length === 0"
        :icon="Layers"
        title="Aucun service pour le moment."
        description="Un service regroupe les actions et ressources qu'une application protège."
      >
        <UiButton size="sm" @click="createOpen = true">Créer un service</UiButton>
      </AppEmptyState>
      <div v-else class="overflow-x-auto">
        <table class="data-table" data-testid="service-table">
          <thead>
            <tr>
              <th scope="col">Service</th>
              <th scope="col">Statut</th>
              <th scope="col" class="max-sm:hidden">Propriétaire</th>
              <th scope="col" class="max-md:hidden">Modifié</th>
              <th scope="col"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="service in list.items.value" :key="service.key">
              <td>
                <NuxtLink :to="`/services/${service.key}`" class="font-medium text-ink hover:underline">{{
                  service.name
                }}</NuxtLink>
                <span class="block font-mono text-xs text-ink-subtle">{{ service.key }}</span>
              </td>
              <td>
                <UiBadge :tone="ACTIVE_STATUS[service.status].tone">{{ ACTIVE_STATUS[service.status].label }}</UiBadge>
              </td>
              <td class="max-sm:hidden">{{ service.owner.name }}</td>
              <td class="text-ink-muted max-md:hidden"><AppRelativeTime :value="service.updatedAt" /></td>
              <td class="w-0 text-right">
                <UiMenu :items="menu(service)">
                  <UiButton variant="ghost" size="sm" :aria-label="`Actions pour ${service.name}`">Actions</UiButton>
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

    <UiDialog
      v-model:open="createOpen"
      title="Créer un service"
      description="La clé est définitive : elle préfixe toutes les actions et ressources du service."
      size="lg"
    >
      <form id="create-service-form" class="grid gap-4" novalidate @submit.prevent="create">
        <div class="grid gap-4 sm:grid-cols-2">
          <UiField id="service-key" label="Clé" hint="Exemple : ntscout" :error="fields.errors.value.key">
            <template #default="{ describedby, invalid }">
              <UiInput
                id="service-key"
                v-model="key"
                class="font-mono"
                maxlength="63"
                autocomplete="off"
                autocapitalize="off"
                :spellcheck="false"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
          <UiField id="service-name" label="Nom" :error="fields.errors.value.name">
            <template #default="{ describedby, invalid }">
              <UiInput
                id="service-name"
                v-model="name"
                maxlength="160"
                autocomplete="off"
                :invalid="invalid"
                :describedby="describedby"
              />
            </template>
          </UiField>
        </div>
        <AdminUserPicker
          id="service-owner"
          v-model="ownerUserId"
          label="Propriétaire"
          :error="fields.errors.value.ownerUserId"
        />
        <UiAlert v-if="fields.general.value && !Object.keys(fields.errors.value).length" tone="danger" live="alert">{{
          fields.general.value
        }}</UiAlert>
      </form>
      <template #footer>
        <UiButton variant="secondary" :disabled="creating" @click="createOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="create-service-form" :loading="creating">Créer le service</UiButton>
      </template>
    </UiDialog>

    <UiDialog
      v-model:open="ownerOpen"
      :title="`Changer le propriétaire de ${target?.name ?? ''}`"
      description="Le propriétaire gère le catalogue du service et lit l'audit qui le concerne."
      size="lg"
    >
      <form id="owner-form" novalidate @submit.prevent="saveOwner">
        <AdminUserPicker id="new-owner" v-model="newOwner" label="Nouveau propriétaire" :error="ownerError" />
      </form>
      <template #footer>
        <UiButton variant="secondary" :disabled="savingOwner" @click="ownerOpen = false">Annuler</UiButton>
        <UiButton type="submit" form="owner-form" :loading="savingOwner">Enregistrer</UiButton>
      </template>
    </UiDialog>

    <UiConfirmDialog
      v-model:open="statusOpen"
      :title="
        target?.status === 'active' ? `Désactiver le service ${target?.name}` : `Réactiver le service ${target?.name}`
      "
      :confirm-label="target?.status === 'active' ? 'Désactiver' : 'Réactiver'"
      :tone="target?.status === 'active' ? 'danger' : 'primary'"
      :consequences="
        target?.status === 'active'
          ? [
              'Aucun nouvel accès ne peut être donné à ce service.',
              'Les applications liées ne reçoivent plus de jeton pour ce service.',
            ]
          : ['Les organisations peuvent de nouveau donner accès à ce service.']
      "
      :action="toggleStatus"
    />
  </div>
</template>
