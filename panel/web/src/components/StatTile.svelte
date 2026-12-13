<script>
  // Große Kennzahl mit Symbol, Farbe und kleinem Verlauf (DNS-Übersicht).
  //   tone: 'accent' | 'bad' | 'ok' | 'warn' · points: Zahlen für den Verlauf (leer = keiner) · href: Ziel beim Anklicken
  import Icon from './Icon.svelte';
  let { label = '', value = '', unit = '', sub = '', icon = 'activity', tone = 'accent', points = [], href = '', onclick = null } = $props();

  const W = 100;
  const H = 30;
  const line = $derived.by(() => {
    if (points.length < 2) return '';
    const max = Math.max(1, ...points);
    return points.map((v, i) => `${((i / (points.length - 1)) * W).toFixed(2)},${(H - 2 - (v / max) * (H - 4)).toFixed(2)}`).join(' ');
  });
</script>

<a class="card tile" style="--tone:var(--{tone})" {href} {onclick}>
  <span class="ico"><Icon name={icon} size={17} /></span>
  <span class="lbl small muted">{label}</span>
  <span class="val">{value}{#if unit}<span class="unit">{unit}</span>{/if}</span>
  <span class="sub tiny muted">{sub}</span>
  {#if line}
    <svg class="spark" viewBox="0 0 {W} {H}" preserveAspectRatio="none" aria-hidden="true">
      <polygon points="0,{H} {line} {W},{H}" />
      <polyline points={line} vector-effect="non-scaling-stroke" />
    </svg>
  {/if}
</a>

<style>
  .tile {
    position: relative;
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-content: start;
    gap: 2px 8px;
    padding: 14px 16px 44px;
    overflow: hidden;
    color: var(--text);
    text-decoration: none;
    border-top: 3px solid var(--tone);
    transition: box-shadow 0.15s;
  }
  .tile:hover {
    box-shadow: var(--shadow-lg);
    text-decoration: none;
  }
  .lbl {
    grid-column: 1;
    grid-row: 1;
    font-weight: 600;
  }
  .ico {
    grid-column: 2;
    grid-row: 1 / span 2;
    width: 32px;
    height: 32px;
    border-radius: 9px;
    display: grid;
    place-items: center;
    color: var(--tone);
    background: color-mix(in srgb, var(--tone) 13%, transparent);
  }
  .val {
    grid-column: 1;
    font-size: 26px;
    line-height: 1.2;
    font-weight: 700;
    white-space: nowrap;
  }
  .unit {
    margin-left: 5px;
    font-size: var(--fs-base);
    font-weight: 600;
    color: var(--muted);
  }
  .sub {
    grid-column: 1 / -1;
    min-height: 1.4em;
  }
  .spark {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    width: 100%;
    height: 34px;
  }
  .spark polygon {
    fill: color-mix(in srgb, var(--tone) 12%, transparent);
  }
  .spark polyline {
    fill: none;
    stroke: var(--tone);
    stroke-width: 2;
    stroke-linejoin: round;
  }
  @media (max-width: 720px) {
    .tile {
      padding: 11px 12px 38px;
    }
    .val {
      font-size: 21px;
    }
    .ico {
      width: 26px;
      height: 26px;
    }
  }
</style>
