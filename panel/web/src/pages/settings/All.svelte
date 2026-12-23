<script>
  // Alle Einstellungen: durchsuchbares Verzeichnis (lib/settings.js) mit aktuellen Werten.
  import Icon from '../../components/Icon.svelte';
  import SearchInput from '../../components/SearchInput.svelte';
  import { SETTINGS } from '../../lib/settings.js';
  import { openSetting } from '../../lib/state.svelte.js';
  import { get } from '../../lib/api.js';
  import { tokens } from '../../lib/pick.js';

  let q = $state('');
  let s = $state(null);
  let d = $state(null);
  get('/settings').then((r) => (s = r)).catch(() => {});
  get('/dns').then((r) => (d = r.settings)).catch(() => {});

  const groups = $derived.by(() => {
    const t = tokens(q);
    return SETTINGS.map((g) => ({ ...g, items: g.items.filter((i) => t.every((w) => `${g.group} ${i.label} ${i.kw || ''}`.toLowerCase().includes(w))) })).filter((g) => g.items.length);
  });
  const value = (i) => (s && i.val ? i.val(s, d) : '') || '';
</script>

<div class="find"><SearchInput bind:value={q} placeholder="Einstellung suchen, z. B. Mailserver, Cache, 2FA …" width="100%" /></div>

<div class="cols">
  {#each groups as g (g.group)}
    <section class="card">
      <div class="card-head">
        <div class="grow">
          <h3>{g.group}</h3>
          {#if g.note}<div class="small muted">{g.note}</div>{/if}
        </div>
      </div>
      <div class="items">
        {#each g.items as i (i.label)}
          <button class="it" onclick={() => openSetting(i.path || g.path, i.id)}>
            <span class="grow">{i.label}</span>
            <span class="val muted small ellipsis">{value(i)}</span>
            <Icon name="chevron" size={14} />
          </button>
        {/each}
      </div>
    </section>
  {:else}
    <div class="card empty"><h3>Nichts gefunden</h3>Keine Einstellung passt zu „{q}“.</div>
  {/each}
</div>

<style>
  .find {
    max-width: 520px;
    margin-bottom: var(--gap);
  }
  .cols {
    columns: 2 420px;
    column-gap: var(--gap);
  }
  .cols > .card {
    break-inside: avoid;
    margin-bottom: var(--gap);
  }
  .items {
    display: flex;
    flex-direction: column;
    padding: 6px;
  }
  .it {
    display: flex;
    align-items: center;
    gap: 12px;
    border: none;
    background: none;
    font: inherit;
    color: var(--text);
    text-align: left;
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }
  .it:hover {
    background: var(--panel-2);
  }
  .it :global(svg) {
    color: var(--muted);
    flex: none;
  }
  .val {
    max-width: 55%;
  }
</style>
