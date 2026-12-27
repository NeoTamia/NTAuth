<script setup lang="ts">
  // Activate, deactivate or revoke one service grant. Revocation is terminal: the confirmation says
  // so and names the service, the person and the organization (spec 5.1).
  import type { ServiceGrant } from "@neotamia/ntauth-contracts";
  import { MoreHorizontal } from "@lucide/vue";
  import type { MenuItem } from "~/lib/ui";

  const props = defineProps<{ grant: ServiceGrant; orgName: string; disabled?: boolean }>();
  const emit = defineEmits<{ changed: [grant: ServiceGrant] }>();
  const { v1, call } = useApi();
  const toast = useToast();
  const deactivateOpen = ref(false);
  const revokeOpen = ref(false);
  const activating = ref(false);

  async function setStatus(status: "active" | "inactive") {
    const updated = await call(() => v1["service-grants"]({ grantId: props.grant.id }).patch({ status }));
    toast.show(
      status === "active"
        ? `Accès ${props.grant.service} réactivé pour ${props.grant.user.name}.`
        : `Accès ${props.grant.service} désactivé pour ${props.grant.user.name}.`
    );
    emit("changed", updated);
  }

  async function activate() {
    activating.value = true;
    try {
      await setStatus("active");
    } catch {
      toast.show("L'accès n'a pas pu être réactivé.", "danger");
    } finally {
      activating.value = false;
    }
  }

  async function revoke() {
    await call(() => v1["service-grants"]({ grantId: props.grant.id }).delete());
    toast.show(`Accès ${props.grant.service} révoqué pour ${props.grant.user.name}.`);
    emit("changed", { ...props.grant, status: "revoked", revokedAt: new Date() });
  }

  const items = computed<MenuItem[]>(() => [
    props.grant.status === "active"
      ? { label: "Désactiver", onSelect: () => (deactivateOpen.value = true) }
      : { label: "Réactiver", onSelect: activate, disabled: activating.value },
    { label: "Révoquer", onSelect: () => (revokeOpen.value = true), tone: "danger", separatorBefore: true },
  ]);
</script>

<template>
  <div class="flex justify-end">
    <UiMenu v-if="grant.status !== 'revoked' && !disabled" :items="items">
      <UiButton
        variant="ghost"
        size="icon-sm"
        :aria-label="`Actions sur l'accès ${grant.service} de ${grant.user.name}`"
        :loading="activating"
      >
        <MoreHorizontal aria-hidden="true" />
      </UiButton>
    </UiMenu>
    <UiConfirmDialog
      v-model:open="deactivateOpen"
      :title="`Désactiver l'accès ${grant.service} de ${grant.user.name} dans ${orgName}`"
      confirm-label="Désactiver"
      :consequences="[
        `${grant.user.name} ne peut plus obtenir de jeton pour ${grant.service} dans ${orgName}.`,
        'Ses policies restent attachées et redeviennent effectives si vous réactivez l\'accès.',
      ]"
      :action="() => setStatus('inactive')"
    />
    <UiConfirmDialog
      v-model:open="revokeOpen"
      :title="`Révoquer l'accès ${grant.service} de ${grant.user.name} dans ${orgName}`"
      confirm-label="Révoquer définitivement"
      :consequences="[
        `${grant.user.name} perd tout accès à ${grant.service} dans ${orgName}, dans un délai de quelques secondes.`,
        'La révocation est définitive : il faudra créer un nouvel accès pour le rétablir.',
      ]"
      :action="revoke"
    />
  </div>
</template>
