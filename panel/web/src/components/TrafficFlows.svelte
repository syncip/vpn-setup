<script>
  // Laufende Verbindungen (GET /dpi/live, alle 3 s): Gerät, Anwendung, Ziel, Weg, Land, Tempo.
  import Icon from './Icon.svelte';
  import Loading from './Loading.svelte';
  import SearchInput from './SearchInput.svelte';
  import { get } from '../lib/api.js';
  import { bytes, speed, duration, fmtNum } from '../lib/format.js';
  import { tokens, matches } from '../lib/pick.js';
  import { catColor, country, filterQuery, groupOf, GROUPS } from '../lib/dpi.svelte.js';

  let { filter = {} } = $props();
  let d = $state(null);
  let err = $state('');
  let paused = $state(false);
  let q = $state('');
  let sort = $state('speed'); // speed | total | since
  let group = $state('');
  let more = $state(false);

  // Nutzer und Gerät filtert der Server, den Rest diese Seite
  const query = $derived(filterQuery(Object.fromEntries(Object.entries(filter).filter(([k]) => k === 'user' || k === 'peer'))).slice(1));
  $effect(() => {
    const url = '/dpi/live' + (query ? '?' + query : '');
    if (paused) return;
    let dead = false,
      timer;
    const load = async () => {
      try {
        const r = document.hidden ? null : await get(url);
        if (dead) return;
        if (r) d = r;
        err = '';
      } catch (e) {
        if (dead) return;
        err = e.message;
      }
      timer = setTimeout(load, 3000);
    };
    load();
    return () => {
      dead = true;
      clearTimeout(timer);
    };
  });

  const keys = { app: 'app', cat: 'cat', host: 'host', proto: 'proto', cc: 'cc', exit: 'exit' };
  const rows = $derived.by(() => {
    const t = tokens(q);
    const list = (d?.flows || []).filter(
      (f) =>
        (!group || groupOf(f.cat) === group) &&
        Object.entries(filter).every(([k, x]) => !keys[k] || String(f[keys[k]]) === String(x.v)) &&
        matches(`${f.device} ${f.owner} ${f.app_name} ${f.host} ${f.ip} ${f.port} ${f.proto_name} ${f.exit_name} ${country(f.cc)}`, t),
    );
    const by = { speed: (f) => f.rate_up + f.rate_down, total: (f) => f.up + f.down, since: (f) => -f.since }[sort];
    return list.sort((a, b) => by(b) - by(a) || b.up + b.down - (a.up + a.down));
  });
  const shown = $derived(more ? rows : rows.slice(0, 60));
  const now = $derived.by(() => (d, Date.now() / 1000));
</script>

{#if err}<div class="notice bad small">{err}</div>{/if}
{#if !d}
  {#if !err}<Loading />{/if}
{:else}
  <div class="card">
    <div class="card-head hd">
      <h3 class="grow">Laufende Verbindungen <span class="muted small" style="font-weight:400">{rows.length === d.total ? fmtNum(d.total) : `${fmtNum(rows.length)} von ${fmtNum(d.total)}`}</span></h3>
      <div class="row wrap" style="gap:8px">
        <SearchInput bind:value={q} placeholder="Gerät, Ziel, Anwendung …" width="220px" />
        <select class="input sm" bind:value={group} aria-label="Kategorie">
          <option value="">Alle Kategorien</option>
          {#each GROUPS as [k, l]}<option value={k}>{l}</option>{/each}
        </select>
        <select class="input sm" bind:value={sort} aria-label="Sortierung">
          <option value="speed">nach Tempo</option>
          <option value="total">nach Datenmenge</option>
          <option value="since">am längsten offen</option>
        </select>
        <button class="btn sm" onclick={() => (paused = !paused)}><Icon name={paused ? 'play' : 'pause'} size={14} /> {paused ? 'Weiter' : 'Anhalten'}</button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="table mcards">
        <thead>
          <tr><th>Gerät</th><th>Anwendung</th><th>Ziel</th><th>Weg</th><th class="right">Tempo</th><th class="right">Daten</th></tr>
        </thead>
        <tbody>
          {#each shown as f (f.id)}
            <tr>
              <td><div class="strong">{f.device}</div><div class="muted tiny">{f.owner}</div></td>
              <td data-label="Anwendung"><div class="row" style="gap:6px"><span class="sw" style="background:{catColor(f.cat)}"></span>{f.app_name}</div><div class="muted tiny">{f.proto_name}</div></td>
              <td data-label="Ziel" class="dst"><div class="ellipsis" title={f.host || f.ip}>{f.host || f.ip || '–'}</div><div class="muted tiny ellipsis">{[f.host && f.ip, f.port && `Port ${f.port}`, country(f.cc)].filter(Boolean).join(' · ')}</div></td>
              <td data-label="Weg" class="small">{f.exit_name}<div class="muted tiny">seit {duration(Math.max(0, now - f.since))}</div></td>
              <td data-label="Tempo" class="right nowrap small num">↓ {speed(f.rate_down)}<div class="muted tiny">↑ {speed(f.rate_up)}</div></td>
              <td data-label="Daten" class="right nowrap small num">↓ {bytes(f.down)}<div class="muted tiny">↑ {bytes(f.up)}</div></td>
            </tr>
          {:else}
            <tr><td colspan="6"><div class="empty small">Gerade keine passenden Verbindungen</div></td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if rows.length > 60}<div class="card-pad"><button class="btn sm" onclick={() => (more = !more)}>{more ? 'Weniger zeigen' : `Alle ${fmtNum(rows.length)} zeigen`}</button></div>{/if}
    {#if d.total > d.flows.length}<div class="muted tiny card-pad">Geladen sind die {fmtNum(d.flows.length)} schnellsten Verbindungen.</div>{/if}
  </div>
{/if}

<style>
  .sw {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    flex: none;
  }
  .hd {
    flex-wrap: wrap;
  }
  .hd h3 {
    flex: 1 0 auto;
  }
  .dst {
    max-width: 300px;
  }
  .num {
    font-variant-numeric: tabular-nums;
  }
</style>
