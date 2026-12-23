<script>
  // Schalter. Beschriftung als children; ohne Beschriftung (in <Setting>) label für Vorleseprogramme angeben.
  let { checked = $bindable(false), onchange, disabled = false, small = false, label = '', id, children } = $props();
</script>

<label class="switch" class:small class:off={disabled}>
  <input {id} type="checkbox" role="switch" bind:checked {disabled} aria-label={children ? undefined : label} onchange={(e) => onchange?.(e.currentTarget.checked)} /><span class="track"></span>
  {#if children}<span>{@render children()}</span>{/if}
</label>

<style>
  .off {
    opacity: 0.55;
    cursor: default;
  }
</style>
