<script setup lang="ts">
  // "Donner accès": an active member of the organization and an active service (spec 5.4).
  import type { Member, Service, ServiceGrant } from "@neotamia/ntauth-contracts";
  import { asApiError } from "~/lib/api-error";
  import { GENERIC_ERROR_MESSAGE, problemMessage } from "~/lib/messages";

  const props = defineProps<{ orgId: string; orgName: string; userId?: string; excludeServices?: readonly string[] }>();
  const emit = defineEmits<{ created: [grant: ServiceGrant] }>();
  const open = defineModel<boolean>("open", { default: false });
  const { v1, call } = useApi();
  const toast = useToast();

  const members = ref<Member[]>([]);
  const services = ref<Service[]>([]);
  const loading = ref(false);
  const loadError = ref<unknown>();
  const selectedUser = ref("");
  const service = ref("");
  const busy = ref(false);
  const error = ref("");

  async function load() {
    loading.value = true;
    loadError.value = undefined;
    try {
      const [memberPage, servicePage] = await Promise.all([
        props.userId
          ? Promise.resolve({ items: [] as Member[], nextCursor: null })
          : call(() =>
              v1.organizations({ orgId: props.orgId }).members.get({ query: { status: "active", limit: 100 } })
            ),
        call(() => v1.services.get({ query: { limit: 100 } })),
      ]);
      members.value = memberPage.items;
      services.value = servicePage.items.filter(
        entry => entry.status === "active" && !(props.excludeServices ?? []).includes(entry.key)
      );
    } catch (failure) {
      loadError.value = failure;
    } finally {
      loading.value = false;
    }
  }

  watch(open, value => {
    if (!value) return;
    selectedUser.value = props.userId ?? "";
    service.value = "";
    error.value = "";
    load();
  });

  const memberOptions = computed(() =>
    members.value.map(member => ({ value: member.userId, label: `${member.name} (${member.email})` }))
  );
  const serviceOptions = computed(() =>
    services.value.map(entry => ({ value: entry.key, label: `${entry.name} (${entry.key})` }))
  );

  async function submit() {
    if (busy.value) return;
    error.value = "";
    if (!selectedUser.value || !service.value) {
      error.value = "Choisissez un membre et un service.";
      return;
    }
    busy.value = true;
    try {
      const grantsApi = v1.organizations({ orgId: props.orgId })["service-grants"];
      const grant = await call(() => grantsApi.post({ service: service.value, userId: selectedUser.value }));
      open.value = false;
      toast.show(`Accès ${grant.service} donné à ${grant.user.name}.`);
      emit("created", grant);
    } catch (failure) {
      const apiError = asApiError(failure);
      error.value =
        apiError.code === "PRINCIPAL_INVALID"
          ? "Ce membre n'est pas actif dans l'organisation."
          : apiError.isUnexpected
            ? GENERIC_ERROR_MESSAGE
            : problemMessage(apiError.code);
    } finally {
      busy.value = false;
    }
  }
</script>

<template>
  <UiDialog
    v-model:open="open"
    title="Donner accès à un service"
    :description="`Le membre pourra obtenir des jetons pour ce service dans ${orgName}. Ses droits fins dépendent des policies.`"
  >
    <div v-if="loading" class="grid gap-3" aria-busy="true">
      <UiSkeleton class="h-10 w-full" />
      <UiSkeleton class="h-10 w-full" />
    </div>
    <AppErrorState v-else-if="loadError" :error="loadError" :retry="load" compact />
    <AppEmptyState
      v-else-if="services.length === 0"
      title="Aucun service actif disponible."
      description="Un administrateur de la plateforme doit d'abord créer ou réactiver le service."
    />
    <form v-else id="grant-form" class="grid gap-4" novalidate @submit.prevent="submit">
      <UiField v-if="!props.userId" id="grant-member" label="Membre">
        <template #default="{ describedby }">
          <UiSelect
            id="grant-member"
            v-model="selectedUser"
            :options="memberOptions"
            placeholder="Choisir un membre actif"
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiField id="grant-service" label="Service">
        <template #default="{ describedby }">
          <UiSelect
            id="grant-service"
            v-model="service"
            :options="serviceOptions"
            placeholder="Choisir un service"
            :describedby="describedby"
          />
        </template>
      </UiField>
      <UiAlert v-if="error" tone="danger" live="alert">{{ error }}</UiAlert>
    </form>
    <template #footer>
      <UiButton variant="secondary" :disabled="busy" @click="open = false">Annuler</UiButton>
      <UiButton type="submit" form="grant-form" :loading="busy" :disabled="loading || services.length === 0">
        Donner accès
      </UiButton>
    </template>
  </UiDialog>
</template>
