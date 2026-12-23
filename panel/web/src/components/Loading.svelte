<script>
  // Einheitlicher Ladezustand. bare: ohne eigene Karte (innerhalb einer Karte)
  let { bare = false } = $props();
</script>

<div class="loading muted small" class:card={!bare} role="status">Lade …</div>

<style>
  .loading {
    padding: var(--pad-y) var(--pad-x);
  }
</style>
