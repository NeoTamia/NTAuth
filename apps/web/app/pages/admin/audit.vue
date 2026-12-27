<script setup lang="ts">
  // Global audit (spec 5.5 and 5.6): every event of the platform for an elevated platform admin.
  definePageMeta({ layout: "admin", middleware: "auth" });
  useHead({ title: "Audit global" });
</script>

<template>
  <div class="max-w-6xl">
    <AppPageHeader
      title="Audit global"
      description="Les événements de la plateforme, conservés 365 jours. Ouvrez une action pour voir son détail et sa référence."
    />
    <AuditExplorer />
  </div>
</template>
