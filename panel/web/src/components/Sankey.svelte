<script>
  // Flussbild der Verkehrsanalyse: Wer → Anwendung → Weg → Land (GET /dpi, Feld „flow“). Die Breite der Bänder
  // ist die Datenmenge, die Farbe die Kategorie-Gruppe der Anwendung. Anklicken eines Blocks = filtern.
  //   heads: Spaltenüberschriften · onpick(node)
  import { bytes } from '../lib/format.js';
  import { catColor, country } from '../lib/dpi.svelte.js';
  let { flow = { nodes: [], links: [] }, heads = [], onpick = () => {} } = $props();

  let width = $state(800);
  const W = $derived(Math.max(660, width)); // schmaler: waagerecht scrollen
  const NW = 10; // Breite eines Blocks
  const TOP = 26;
  const PAD = 6;
  const LINE = 17; // Platz je Beschriftung

  const name = (n) => (n.col === 3 && !n.rest ? country(n.key) : n.name);
  const lay = $derived.by(() => {
    const cols = [0, 1, 2, 3].map((c) => flow.nodes.filter((n) => n.col === c));
    // gleichnamige Geräte: Server dazuschreiben
    const twins = {};
    for (const n of cols[0]) twins[n.name] = (twins[n.name] || 0) + 1;
    const label = (n) => (n.sub && twins[n.name] > 1 ? `${n.name} · ${n.sub.split(' · ').pop()}` : name(n));
    const rows = Math.max(1, ...cols.map((c) => c.length));
    const H = Math.max(300, rows * 34);
    // größter Maßstab, bei dem jede Spalte samt Beschriftungen passt
    const need = (k) => Math.max(...cols.map((c) => c.reduce((a, n) => a + Math.max(n.v * k + PAD, LINE), 0)));
    let lo = 0,
      hi = H / Math.max(1, ...cols.map((c) => c.reduce((a, n) => a + n.v, 0)));
    for (let i = 0; i < 40; i++) {
      const m = (lo + hi) / 2;
      if (need(m) <= H) lo = m;
      else hi = m;
    }
    const k = lo;
    const pos = {};
    const step = (W - NW - 165) / 3; // rechts Platz für die Ländernamen
    cols.forEach((c, ci) => {
      const used = c.reduce((a, n) => a + Math.max(n.v * k + PAD, LINE), 0);
      const extra = c.length > 1 ? Math.min(14, (H - used) / (c.length - 1)) : 0;
      let y = TOP;
      for (const n of c) {
        const h = Math.max(1.5, n.v * k);
        pos[n.id] = { ...n, x: ci * step, y, h, out: 0, in: 0, label: label(n) };
        y += Math.max(n.v * k + PAD, LINE) + extra;
      }
    });
    const links = flow.links.map((l) => ({ ...l, a: pos[l.from], b: pos[l.to], w: l.v * k })).filter((l) => l.a && l.b);
    links.sort((x, y) => x.a.y - y.a.y || x.b.y - y.b.y);
    for (const l of links) {
      l.ya = l.a.y + l.a.out + l.w / 2;
      l.a.out += l.w;
    }
    links.sort((x, y) => x.b.y - y.b.y || x.a.y - y.a.y);
    for (const l of links) {
      l.yb = l.b.y + l.b.in + l.w / 2;
      l.b.in += l.w;
      const x0 = l.a.x + NW,
        x1 = l.b.x,
        m = (x0 + x1) / 2;
      l.d = `M${x0},${l.ya}C${m},${l.ya} ${m},${l.yb} ${x1},${l.yb}`;
      const app = l.a.col === 1 ? l.a : l.b.col === 1 ? l.b : null;
      l.color = app && !app.rest ? catColor(app.cat) : 'var(--k-rest)';
    }
    const nodes = Object.values(pos);
    return { nodes, links, step, H: Math.max(TOP + 40, ...nodes.map((n) => n.y + Math.max(n.h, 14))) + 6 };
  });
  const total = $derived(flow.nodes.filter((n) => n.col === 0).reduce((a, n) => a + n.v, 0));
  const pct = (v) => (total ? ((v / total) * 100).toLocaleString('de-DE', { maximumFractionDigits: 1 }) : 0) + ' %';

  let hot = $state(null); // { node } | { link }
  let tip = $state(null);
  const lit = (l) => !hot || hot === l.from || hot === l.to || hot === l.from + '>' + l.to;
  let box = $state();
  function move(e, id, text, v) {
    hot = id;
    const r = box.getBoundingClientRect();
    tip = { x: Math.min(e.clientX - r.left + 14, Math.max(0, r.width - 230)), y: e.clientY - r.top + 14, text, v };
  }
  const off = () => ((hot = null), (tip = null));
  const can = (n) => !n.rest && !(n.col === 3 && !n.key);
  const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
  const chars = $derived(Math.max(8, Math.floor((lay.step - NW - 60) / 6.6)));
</script>

<div class="outer" bind:this={box}>
  <div class="wrap" bind:clientWidth={width}>
    <svg width={W} height={lay.H} role="group" aria-label="Datenfluss: {heads.join(', ')}">
      {#each heads as h, i}<text class="head" x={i * lay.step} y="12">{h}</text>{/each}
      {#each lay.links as l (l.from + l.to)}
        <path
          d={l.d}
          stroke={l.color}
          stroke-width={Math.max(1, l.w)}
          class:dim={!lit(l)}
          class:on={hot && lit(l)}
          role="presentation"
          onpointermove={(e) => move(e, l.from + '>' + l.to, `${l.a.label} → ${l.b.label}`, l.v)}
          onpointerleave={off}
        />
      {/each}
      {#each lay.nodes as n (n.id)}
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <g
          class="node"
          class:click={can(n)}
          role={can(n) ? 'button' : 'img'}
          tabindex={can(n) ? 0 : -1}
          aria-label="{n.label}: {bytes(n.v)}, {pct(n.v)}{can(n) ? ' – danach filtern' : ''}"
          onclick={() => can(n) && (off(), onpick(n))}
          onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && can(n) && (e.preventDefault(), onpick(n))}
          onfocus={() => (hot = n.id)}
          onblur={off}
          onpointermove={(e) => move(e, n.id, n.sub ? `${n.name} (${n.sub})` : n.label, n.v)}
          onpointerleave={off}
        >
          <rect class="hit" x={n.x} y={n.y - 2} width={Math.min(lay.step * 0.6, 170)} height={Math.max(n.h, 14) + 2} />
          <rect class="bar" x={n.x} y={n.y} width={NW} height={n.h} rx="2" style="fill:{n.col === 1 ? (n.rest ? 'var(--k-rest)' : catColor(n.cat)) : 'var(--muted)'}" />
          <text x={n.x + NW + 6} y={n.y + Math.min(n.h / 2, 200) + (n.h < 14 ? 7 - n.h / 2 : 0)} dy="0.35em">{cut(n.label, n.col === 3 ? 18 : chars)}<tspan class="v" dx="5">{bytes(n.v)}</tspan></text>
        </g>
      {/each}
    </svg>
  </div>
  {#if tip}
    <div class="tip" style="left:{tip.x}px;top:{tip.y}px"><b>{bytes(tip.v)}</b> <span class="muted">{pct(tip.v)}</span><div class="small">{tip.text}</div></div>
  {/if}
</div>

<style>
  .outer {
    position: relative;
    padding: 4px 16px 14px;
  }
  .wrap {
    overflow-x: auto;
  }
  svg {
    display: block;
  }
  path {
    fill: none;
    stroke-opacity: 0.32;
    transition: stroke-opacity 0.12s;
  }
  path.dim {
    stroke-opacity: 0.08;
  }
  path.on {
    stroke-opacity: 0.6;
  }
  text {
    font-size: 12px;
    fill: var(--text);
    paint-order: stroke;
    stroke: var(--panel);
    stroke-width: 3px;
    stroke-linejoin: round;
  }
  .head {
    fill: var(--muted);
    font-size: 11px;
  }
  .v {
    fill: var(--muted);
    font-size: 11px;
  }
  .hit {
    fill: transparent;
  }
  .node.click {
    cursor: pointer;
  }
  .node:focus {
    outline: none;
  }
  .node:focus-visible .bar {
    stroke: var(--accent);
    stroke-width: 2;
  }
  .tip {
    position: absolute;
    z-index: 5;
    pointer-events: none;
    max-width: 230px;
    padding: 6px 10px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    background: var(--panel);
    box-shadow: var(--shadow-lg);
    font-size: var(--fs-sm);
  }
</style>
