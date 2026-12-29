<template>
  <div>
    <router-link
      class="fw-bold text-break"
      :to="{ name: 'Component', params: { uuid: finding.component_uuid } }"
      >{{ finding.component_name }} {{ finding.component_version }}</router-link
    >
    <div class="text-break">
      <span
        class="label label-source me-1"
        :class="`label-source-${finding.source.toLowerCase()}`"
        >{{ finding.source }}</span
      >
      <router-link
        :to="{
          name: 'Vulnerability',
          params: { source: finding.source, vulnId: finding.vuln_id },
        }"
        >{{ finding.vuln_id }}</router-link
      >
    </div>
    <div class="mt-1">
      <span
        class="badge me-1"
        :class="`severity-${finding.severity.toLowerCase()}-bg`"
        >{{ $t(`severity.${finding.severity.toLowerCase()}`) }}</span
      >
      <span v-if="finding.is_kev" class="badge text-bg-danger me-1">KEV</span>
      <span v-if="finding.epss_score != null" class="text-muted font-xs"
        >EPSS {{ (finding.epss_score * 100).toFixed(1) }}%</span
      >
    </div>
  </div>
</template>

<script setup>
defineProps({
  finding: { type: Object, required: true },
});
</script>
