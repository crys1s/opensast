<script>
  const note = decodeURIComponent(location.hash.slice(1));
  const title = "<b>Note</b>";
</script>
<h1>{@html title}</h1>
{note}
