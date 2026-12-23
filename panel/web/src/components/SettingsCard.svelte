<script>
  // Karte auf einer Einstellungsseite: Titel, ein Satz Erklärung, rechts ein Zustand (badge), darunter Zeilen
  // aus <Setting>. info: ausführliche Hilfe als „i“-Popup. setting: Sprungziel für die ganze Karte.
  import Info from './Info.svelte';
  let { title, desc = '', setting, info, badge, children } = $props();
</script>

<section class="card" data-setting={setting}>
  <div class="card-head">
    <div class="grow">
      <h3>{title}{#if info}<Info {title} wide>{@render info()}</Info>{/if}</h3>
      {#if desc}<div class="small muted">{desc}</div>{/if}
    </div>
    {@render badge?.()}
  </div>
  <div class="rows">{@render children?.()}</div>
</section>

<style>
  .rows {
    display: flex;
    flex-direction: column;
  }
</style>
