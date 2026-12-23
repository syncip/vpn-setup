<script>
  // Eine Einstellung: links Name und Erklärung, rechts das Feld (Handy: untereinander).
  //   id: Name aus lib/settings.js (Sprungziel) · for: id des Eingabefelds · help: kurzer Satz, immer sichtbar
  //   info: ausführliche Hilfe als „i“ (Text oder Snippet) · wide: Feld in voller Breite unter dem Text
  //   inline: schmales Feld (Schalter), bleibt auch auf dem Handy rechts
  import Info from './Info.svelte';
  let { id, label, for: target, help = '', info, wide = false, inline = false, children } = $props();
</script>

<div class="setting" class:wide class:inline data-setting={id}>
  <div class="txt">
    <span class="name">
      {#if target}<label for={target}>{label}</label>{:else}{label}{/if}
      {#if typeof info === 'string'}<Info title={label} text={info} />{:else if info}<Info title={label} wide>{@render info()}</Info>{/if}
    </span>
    {#if help}<span class="help">{help}</span>{/if}
  </div>
  <div class="ctl">{@render children?.()}</div>
</div>

<style>
  .setting {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: 6px 28px;
    align-items: center;
    padding: var(--pad-y) var(--pad-x);
    border-top: 1px solid var(--border);
  }
  .setting:first-child {
    border-top: none;
  }
  .txt {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .name {
    font-weight: 600;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .ctl {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }
  .inline {
    grid-template-columns: minmax(0, 1fr) auto;
  }
  .wide {
    grid-template-columns: minmax(0, 1fr);
    gap: 10px;
  }
  @media (max-width: 720px) {
    .setting:not(.inline) {
      grid-template-columns: minmax(0, 1fr);
      gap: 8px;
    }
  }
</style>
