<template>
  <p v-html="term"></p>               <!-- expect: SAST-XSS-001 | -->
</template>
<script setup lang="ts">
import { useRoute } from "vue-router";
const route = useRoute();
const term: string = String(route.query.q);
document.getElementById("t")!.innerHTML = location.hash.slice(1);   // expect: SAST-XSS-001
</script>
