<script>
  // Ring mit beschrifteter Legende (Anteile am Ganzen). items: [{ label, value, color, onclick? }]
  import { fmtNum } from '../lib/format.js';
  let { items = [], center = '', centerSub = '' } = $props();

  const R = 42;
  const C = 2 * Math.PI * R;
  const total = $derived(items.reduce((a, i) => a + i.value, 0));
  const pct = (v) => (total ? Math.round((v / total) * 1000) / 10 : 0);
  let hover = $state(-1);
  const arcs = $derived.by(() => {
    let at = 0;
    const gap = items.filter((i) => i.value > 0).length > 1 ? 2 : 0;
    return items.map((i) => {
      const len = total ? (i.value / total) * C : 0;
      const a = { len: len > 0 ? Math.max(0.5, len - gap) : 0, at };
      at += len;
      return a;
    });
  });
</script>

<div class="donut">
  <div class="ring">
    <svg viewBox="0 0 100 100" aria-hidden="true">
      <circle cx="50" cy="50" r={R} class="bg" />
      {#each items as it, i}
        {#if arcs[i].len > 0}
          <circle
            cx="50"
            cy="50"
            r={R}
            class="arc"
            class:dim={hover >= 0 && hover !== i}
            style="stroke:{it.color}"
            stroke-dasharray="{arcs[i].len} {C}"
            stroke-dashoffset={-arcs[i].at}
            role="presentation"
            onmouseenter={() => (hover = i)}
            onmouseleave={() => (hover = -1)}
          />
        {/if}
      {/each}
    </svg>
    <div class="mid">
      <b>{hover >= 0 ? `${pct(items[hover].value)} %` : center}</b>
      <span class="tiny muted">{hover >= 0 ? items[hover].label : centerSub}</span>
    </div>
  </div>
  <div class="leg">
    {#each items as it, i}
      <button class="li" class:dim={hover >= 0 && hover !== i} disabled={!it.onclick} onclick={it.onclick} onmouseenter={() => (hover = i)} onmouseleave={() => (hover = -1)}>
        <span class="sw" style="background:{it.color}"></span>
        <span class="small ellipsis grow">{it.label}</span>
        <span class="tiny muted">{fmtNum(it.value)}</span>
        <span class="small num">{pct(it.value)} %</span>
      </button>
    {/each}
  </div>
</div>

<style>
  .donut {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: 14px 20px;
    padding: 4px 16px 16px;
  }
  .ring {
    position: relative;
    width: 148px;
    flex: none;
  }
  svg {
    display: block;
    transform: rotate(-90deg);
  }
  circle {
    fill: none;
    stroke-width: 11;
  }
  .bg {
    stroke: var(--panel-2);
  }
  .arc {
    transition: opacity 0.15s;
  }
  .dim {
    opacity: 0.35;
  }
  .mid {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    pointer-events: none;
    text-align: center;
    padding: 0 24px;
  }
  .mid b {
    font-size: var(--fs-xl);
    line-height: 1.2;
  }
  .leg {
    flex: 1 1 190px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .li {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 4px 6px;
    border: none;
    border-radius: 6px;
    background: none;
    color: var(--text);
    font: inherit;
    text-align: left;
    transition: opacity 0.15s;
  }
  .li:not(:disabled) {
    cursor: pointer;
  }
  .li:not(:disabled):hover {
    background: var(--panel-2);
  }
  .sw {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    flex: none;
  }
  .num {
    min-width: 50px;
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
</style>
