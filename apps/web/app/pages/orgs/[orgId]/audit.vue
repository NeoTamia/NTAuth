<script setup lang="ts">
  // Audit of the organization (spec 5.4 and 5.6): the shared explorer, locked on this organization.
  definePageMeta({ layout: "account", middleware: "auth" });

  const route = useRoute();
  const orgId = computed(() => String(route.params.orgId));
  const { organization } = useOrganization(orgId);
  useHead({ title: computed(() => `Audit · ${organization.value?.name ?? "Organisation"}`) });
</script>

<template>
  <OrgFrame
    :org-id="orgId"
    title="Audit"
    description="Les actions enregistrées dans l'organisation, conservées 365 jours."
  >
    <AuditExplorer :organization-id="orgId" />
  </OrgFrame>
</template>
