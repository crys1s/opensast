<template>
  <p>{{ term }}</p>
  <!-- <p v-html="term"></p> -->
  <p v-html="clean"></p>
</template>
<script setup lang="ts">
import { useRoute } from "vue-router";
import DOMPurify from "dompurify";
const route = useRoute();
const term: string = String(route.query.q);
const clean = DOMPurify.sanitize(term);
</script>
