<script>
  // Speichern-Leiste einer Einstellungsseite: erscheint unten, sobald etwas geändert wurde – genau eine je Seite.
  import Icon from './Icon.svelte';
  let { form, onsave, dirty = form.dirty, onreset = () => form.reset() } = $props();
  let busy = $state(false);
  async function save() {
    busy = true;
    await onsave();
    busy = false;
  }
</script>

{#if dirty}
  <div class="savebar" role="region" aria-label="Änderungen speichern">
    <Icon name="edit" size={16} />
    <span class="grow">Nicht gespeicherte Änderungen</span>
    <button class="btn ghost" onclick={onreset} disabled={busy}>Verwerfen</button>
    <button class="btn primary" onclick={save} disabled={busy}>{busy ? 'Speichere …' : 'Speichern'}</button>
  </div>
{/if}

<style>
  .savebar {
    position: sticky;
    bottom: 14px;
    z-index: 15;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 10px 9px 16px;
    border-radius: var(--radius);
    border: 1px solid var(--accent);
    background: var(--panel);
    box-shadow: var(--shadow-lg);
    font-weight: 550;
  }
  .savebar :global(svg) {
    color: var(--accent);
    flex: none;
  }
</style>
