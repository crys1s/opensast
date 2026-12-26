<script>
  const note = decodeURIComponent(location.hash.slice(1));
</script>
<h1>Note</h1>
{@html note}  <!-- expect: SAST-XSS-001 | -->
