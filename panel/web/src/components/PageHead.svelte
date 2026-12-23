<script>
  // Seitenkopf: Bereich, Titel (beides aus dem Menü, lib/nav.js), ein Satz Erklärung, rechts die Aktionen.
  // Darunter auf dem Handy die Reiter des Bereichs.
  //   help: ausführliche Erklärung als „i“-Popup (Snippet), helpTitle: dessen Überschrift
  import Icon from './Icon.svelte';
  import Info from './Info.svelte';
  import LayoutButton from './LayoutButton.svelte';
  import { layout } from '../lib/layout.svelte.js';
  import { current } from '../lib/nav.js';
  import { route } from '../lib/state.svelte.js';
  let { subtitle = '', children, help, helpTitle = '', helpWide = false } = $props();
  const here = $derived(current(route.path));
  // aktiven Reiter auf dem Handy in den sichtbaren Bereich holen
  let tabs = $state();
  $effect(() => {
    here.sub;
    const el = tabs?.querySelector('.active');
    if (el) tabs.scrollLeft = el.offsetLeft - (tabs.clientWidth - el.clientWidth) / 2;
  });
</script>

{#if here.area?.subs}
  <nav class="tabs pagetabs" bind:this={tabs} aria-label={here.area.label}>
    {#each here.area.subs as s (s[0])}
      <a href="#{s[0]}" class:active={s === here.sub}><Icon name={s[2]} size={14} /> {s[1]}</a>
    {/each}
  </nav>
{/if}
<div class="page-head">
  <div class="grow">
    {#if here.sub}<div class="area">{here.area.label}</div>{/if}
    <h1>{here.title}{#if help}<Info title={helpTitle || here.title} wide={helpWide}>{@render help()}</Info>{/if}</h1>
    {#if subtitle}<div class="muted small">{subtitle}</div>{/if}
  </div>
  {#if children || layout.active}
    <div class="row wrap">
      <LayoutButton />
      {#if children}{@render children()}{/if}
    </div>
  {/if}
</div>

<style>
  .page-head {
    display: flex;
    align-items: flex-end;
    gap: 8px 16px;
    margin-bottom: 16px;
    flex-wrap: wrap;
  }
  .area {
    font-size: var(--fs-sm);
    font-weight: 600;
    color: var(--accent);
  }
  h1 {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .tabs {
    position: relative;
  }
  @media (max-width: 900px) {
    .area {
      display: none;
    }
  }
</style>
