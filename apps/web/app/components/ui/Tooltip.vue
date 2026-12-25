<script setup lang="ts">
  import { TooltipContent, TooltipPortal, TooltipProvider, TooltipRoot, TooltipTrigger } from "reka-ui";

  defineProps<{ text: string }>();
</script>

<template>
  <TooltipProvider :delay-duration="300" :skip-delay-duration="200">
    <TooltipRoot>
      <TooltipTrigger as-child><slot /></TooltipTrigger>
      <TooltipPortal>
        <TooltipContent
          :side-offset="6"
          class="z-50 rounded-md bg-ink px-2 py-1 text-xs text-canvas shadow-raised [animation:ntauth-fade_120ms_ease-out]"
        >
          {{ text }}
        </TooltipContent>
      </TooltipPortal>
    </TooltipRoot>
  </TooltipProvider>
</template>
