<script>
  // Rangliste mit Anteilsbalken (Verkehrsanalyse): Name, Balken, Datenmenge, Prozent. Anklicken = filtern.
  //   rows: [{key, name, sub?, cat?, up, down}] · total: Bezug für die Prozente · color(row): Punktfarbe
  import { bytes, fmtNum } from '../lib/format.js';
  let { title = '', rows = [], n = rows.length, total = 0, limit = 8, href = '', color = null, onpick = null, active = null, can = () => true } = $props();
  const max = $derived(Math.max(1, ...rows.map((r) => r.up + r.down)));
  const pct = (v) => (total ? ((v / total) * 100).toLocaleString('de-DE', { minimumFractionDigits: 1, maximumFractionDigits: 1 }) : '0') + ' %';
</script>

<section class="card">
  <div class="card-head">
    <h3 class="grow">{title} <span class="muted small" style="font-weight:400">{fmtNum(n)}</span></h3>
    {#if href}<a class="btn sm ghost" {href}>Alle</a>{/if}
  </div>
  <div class="list">
    {#each rows.slice(0, limit) as r (r.key)}
      {@const v = r.up + r.down}
      <button class="it" class:sel={active === r.key} disabled={!onpick || !can(r)} onclick={() => onpick(r)} title="↓ {bytes(r.down)} · ↑ {bytes(r.up)}">
        {#if color}<span class="sw" style="background:{color(r)}"></span>{/if}
        <span class="nm"><span class="ellipsis small">{r.name}</span>{#if r.sub}<span class="ellipsis tiny muted">{r.sub}</span>{/if}</span>
        <span class="track"><span style="width:{(v / max) * 100}%;{color ? `background:${color(r)}` : ''}"></span></span>
        <span class="small val">{bytes(v)}</span>
        <span class="tiny muted pc">{pct(v)}</span>
      </button>
    {:else}
      <div class="empty small">Nichts aufgezeichnet</div>
    {/each}
  </div>
</section>

<style>
  .list {
    padding: 6px 8px 10px;
  }
  .it {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 5px 8px;
    border: 0;
    border-radius: 6px;
    background: none;
    color: var(--text);
    font: inherit;
    text-align: left;
  }
  .it:not(:disabled) {
    cursor: pointer;
  }
  .it:not(:disabled):hover,
  .it.sel {
    background: var(--accent-soft);
  }
  .sw {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    flex: none;
  }
  .nm {
    display: flex;
    flex-direction: column;
    flex: 1 1 0;
    min-width: 0;
  }
  .track {
    flex: 0 1 90px;
    height: 6px;
    border-radius: 3px;
    background: var(--border);
    overflow: hidden;
  }
  .track span {
    display: block;
    height: 100%;
    border-radius: 3px;
    background: var(--accent);
  }
  .val {
    width: 62px;
    text-align: right;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .pc {
    width: 44px;
    text-align: right;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
</style>
