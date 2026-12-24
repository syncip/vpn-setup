<script>
  // Verkehrsanalyse (DPI): wer → welche Anwendung → über welchen Weg → in welches Land. Alle Unterseiten teilen sich
  // Zeitraum und Filter (lib/dpi.svelte.js); fast alles lässt sich anklicken, um danach zu filtern.
  import Chart from '../components/Chart.svelte';
  import Icon from '../components/Icon.svelte';
  import Loading from '../components/Loading.svelte';
  import PageHead from '../components/PageHead.svelte';
  import PeriodPicker from '../components/PeriodPicker.svelte';
  import Sankey from '../components/Sankey.svelte';
  import SearchInput from '../components/SearchInput.svelte';
  import ShareList from '../components/ShareList.svelte';
  import TrafficFlows from '../components/TrafficFlows.svelte';
  import { confirmDialog } from '../components/Confirm.svelte';
  import { get, post, put, run } from '../lib/api.js';
  import { bytes, date, fmtNum } from '../lib/format.js';
  import { resolve, query, GRAIN_WORD } from '../lib/period.js';
  import { tokens, matches } from '../lib/pick.js';
  import { go, meta } from '../lib/state.svelte.js';
  import { GROUPS, FILTER_LABEL, catColor, country, dropFilter, filterQuery, flt, groupOf, pickRow } from '../lib/dpi.svelte.js';

  let { tab = 'overview' } = $props();
  $effect(() => {
    if (!['overview', 'devices', 'apps', 'hosts', 'live'].includes(tab)) go('/traffic', true);
  });

  let period = $state(null);
  let tick = $state(0);
  const per = $derived.by(() => (tick, resolve(period || { mode: '24h' })));
  let d = $state(null);
  let err = $state('');
  let seq = 0;
  $effect(() => {
    const url = `/dpi?${query(per)}${filterQuery(flt.f)}`;
    const { from, to } = per;
    const my = ++seq;
    get(url)
      .then((r) => my === seq && ((d = { ...r, from, to }), (err = '')))
      .catch((e) => my === seq && (err = e.message));
  });
  $effect(() => {
    const iv = setInterval(() => !document.hidden && tab !== 'live' && tick++, 60000);
    return () => clearInterval(iv);
  });

  const st = $derived(d?.state);
  const total = $derived(d ? d.total.up + d.total.down : 0);
  const filters = $derived(Object.entries(flt.f));
  const countries = $derived((d?.countries || []).map((r) => ({ ...r, name: country(r.key) })));
  const coverage = $derived(d?.counted ? Math.min(100, Math.round((total / d.counted) * 100)) : null);

  // ---------- Verlauf je Farbgruppe ----------
  const chart = $derived.by(() => {
    const by = new Map();
    const used = new Set();
    for (const s of d?.series || []) {
      const p = by.get(s.t) || { ts: s.t * 1000 };
      const g = groupOf(s.cat);
      p[g] = (p[g] || 0) + s.up + s.down;
      used.add(g);
      by.set(s.t, p);
    }
    return { points: [...by.values()], series: GROUPS.filter(([g]) => used.has(g)).map(([key, label]) => ({ key, label, color: `var(--k-${key})` })) };
  });

  function pickNode(n) {
    const one = flt.f.user || flt.f.peer;
    const dim = [one ? 'devices' : 'users', 'apps', 'exits', 'countries'][n.col];
    pickRow(dim, (d[dim] || []).find((r) => r.key === n.key) || n);
  }

  // ---------- Tabellen ----------
  let q = $state('');
  let sort = $state('sum'); // sum | down | up | conns | name
  let more = $state(false);
  let byUser = $state(false);
  $effect(() => {
    tab;
    q = '';
    more = false;
  });
  const dim = $derived({ devices: byUser ? 'users' : 'devices', apps: 'apps', hosts: 'hosts' }[tab]);
  const rows = $derived.by(() => {
    if (!dim || !d) return [];
    const t = tokens(q);
    const list = (d[dim] || []).filter((r) => matches(`${r.name} ${r.sub || ''} ${catName(r.cat)}`, t));
    const by = { sum: (r) => r.up + r.down, down: (r) => r.down, up: (r) => r.up, conns: (r) => r.conns }[sort];
    return by ? list.sort((a, b) => by(b) - by(a)) : list.sort((a, b) => a.name.localeCompare(b.name, 'de'));
  });
  const shown = $derived(more ? rows : rows.slice(0, 100));
  const catName = (c) => (d?.cat_names || []).find((x) => x[0] === c)?.[1] || '';
  const pct = (v) => (total ? (v / total) * 100 : 0);

  // ---------- Schalter ----------
  let busy = $state(false);
  async function enable() {
    const ok = await confirmDialog({
      title: 'Verkehrsanalyse einschalten?',
      text: 'Das Panel zeichnet dann je Gerät auf, welche Dienste und Ziele benutzt werden. Sag das den Nutzern vorher, das ist personenbezogen. VLESS-Verbindungen brechen beim Einschalten einmal kurz ab, weil Xray neu startet.',
      ok: 'Einschalten',
    });
    if (!ok) return;
    busy = true;
    if (await run(() => put('/settings', { dpi_enabled: '1' }), 'Verkehrsanalyse eingeschaltet')) tick++;
    busy = false;
  }
  async function reset() {
    const u = flt.f.user;
    const ok = await confirmDialog({
      title: 'Aufzeichnung löschen?',
      text: `${u ? `Alle Daten der Verkehrsanalyse von „${u.name}“` : 'Alle Daten der Verkehrsanalyse, von allen Nutzern,'} werden gelöscht. Das lässt sich nicht rückgängig machen. Verbrauch und Limits bleiben unverändert.`,
      ok: 'Löschen',
      danger: true,
    });
    if (ok && (await run(() => post('/dpi/reset', { user: Number(u?.v) || 0 }), 'Aufzeichnung gelöscht'))) tick++;
  }
</script>

{#snippet tile(label, value, sub, href = undefined)}
  <a class="card card-pad tile" {href}><span class="muted small">{label}</span><b>{value}</b><span class="muted tiny">{sub}</span></a>
{/snippet}

<PageHead subtitle="Wer lädt was, über welchen Weg und wohin" helpTitle="So funktioniert die Verkehrsanalyse" helpWide>
  {#snippet help()}
    <p>Das Panel liest nur den Anfang jeder Verbindung mit und erkennt daran Protokoll und Zielname (TLS, QUIC, HTTP und weitere). Fehlt der Name, hilft die Antwort des Panel-DNS. Die Mengen kommen aus der Verbindungstabelle des Kernels.</p>
    <p><b>Gespeichert</b> werden Mengen je Stunde, Gerät, Anwendung, Ziel, Land und Weg. Inhalte und vollständige Adressen (URLs) werden nie gespeichert, bei HTTPS sind sie ohnehin nicht lesbar.</p>
    <p><b>Grenzen:</b> Hysteria2 meldet nur TCP und keinen Weg. VLESS ist nur je Nutzer unterscheidbar; hat jemand mehrere VLESS-Zugänge, steht dort „mehrere VLESS-Zugänge“. Mit verschlüsseltem Zielnamen (ECH) und fremdem DNS bleibt ein Ziel unerkannt.</p>
  {/snippet}
  <a class="btn" href="#/settings/general"><Icon name="settings" size={16} /> Einstellungen</a>
  {#if st?.since}<button class="btn danger" onclick={reset}><Icon name="trash" size={16} /> Aufzeichnung löschen</button>{/if}
</PageHead>

{#if err}<div class="notice bad small gapb">{err}</div>{/if}
{#if !d}
  {#if !err}<Loading />{/if}
{:else if !st.enabled && !st.since}
  <div class="card card-pad off">
    <h3>Die Verkehrsanalyse ist aus</h3>
    <p class="muted">Eingeschaltet siehst du je Gerät, welche Anwendungen und Ziele es nutzt, wie viel dabei fließt und über welchen Ausgang es in welches Land geht. Alles bleibt auf diesem Server.</p>
    <ul class="small">
      <li>Gespeichert werden Mengen und Zielnamen, keine Inhalte. Nach {st.days} Tagen löscht das Panel sie.</li>
      <li>Zielnamen lassen sich abschalten, einzelne Nutzer ausnehmen.</li>
      <li>Es geht um Daten deiner Nutzer: Informiere sie, bevor du einschaltest.</li>
    </ul>
    <button class="btn primary" onclick={enable} disabled={busy}><Icon name="power" size={16} /> Einschalten</button>
  </div>
{:else}
  {#if !st.enabled}
    <div class="notice warn small gapb spread"><span>Die Verkehrsanalyse ist aus. Du siehst ältere Aufzeichnungen.</span><button class="btn sm" onclick={enable} disabled={busy}>Einschalten</button></div>
  {:else if st.err}
    <div class="notice bad small gapb">Die Aufzeichnung ist unvollständig: {st.err}</div>
  {:else if !st.running && !meta.dry_run}
    <div class="notice small gapb">Die Aufzeichnung startet gerade. Erste Werte erscheinen nach etwa einer Minute.</div>
  {/if}

  <div class="bar">
    {#if tab !== 'live'}<PeriodPicker id="dpi" bind:value={period} start="24h" />{/if}
    {#each filters as [k, x] (k)}
      <button class="chip" onclick={() => dropFilter(k)} title="Filter entfernen"><span class="muted">{FILTER_LABEL[k]}</span> <span class="ellipsis">{x.name}</span> <Icon name="x" size={13} /></button>
    {/each}
    {#if filters.length > 1}<button class="btn ghost sm" onclick={() => (flt.f = {})}>Alle Filter entfernen</button>{/if}
  </div>

  {#if tab === 'live'}
    <TrafficFlows filter={flt.f} />
  {:else if tab === 'overview'}
    <div class="stack">
      <div class="tiles">
        {@render tile('Verkehr', bytes(total), `↓ ${bytes(d.total.down)} · ↑ ${bytes(d.total.up)}`)}
        {@render tile('Geräte', fmtNum(d.n_devices), `${fmtNum(d.n_users)} Nutzer`, '#/traffic/devices')}
        {@render tile('Anwendungen', fmtNum(d.n_apps), d.apps[0] ? `vorn: ${d.apps[0].name}` : '', '#/traffic/apps')}
        {@render tile('Ziele', st.hosts ? fmtNum(d.n_hosts) : '–', st.hosts ? `in ${fmtNum(d.countries.filter((c) => c.key).length)} Ländern` : 'nicht gespeichert', '#/traffic/hosts')}
        {#if coverage !== null}{@render tile('Zugeordnet', `${coverage} %`, `von ${bytes(d.counted)} gezählt`)}{/if}
      </div>

      {#if !total}
        <div class="card empty"><h3>Nichts aufgezeichnet</h3><p>Im gewählten Zeitraum{filters.length ? ' gibt es mit diesen Filtern' : ' gibt es'} keine Daten{st.since ? `. Die Aufzeichnung beginnt am ${date(st.since, true)}` : ''}.</p></div>
      {:else}
        <section class="card">
          <div class="card-head"><div class="grow"><h3>Datenfluss</h3><div class="small muted">Bandbreite = Datenmenge, Farbe = Art der Anwendung. Anklicken filtert.</div></div></div>
          <Sankey flow={d.flow} heads={[flt.f.user || flt.f.peer ? 'Gerät' : 'Nutzer', 'Anwendung', 'Weg', 'Land']} onpick={pickNode} />
        </section>

        <Chart
          id="dpi-cats"
          title="Verlauf nach Kategorie"
          sub="je {GRAIN_WORD[d.grain] || 'Stunde'}"
          series={chart.series}
          points={chart.points}
          unit="bytes"
          kinds={['bars', 'area', 'line']}
          stack
          bucket={d.bucket * 1000}
          grain={d.grain}
          from={d.from}
          to={d.to}
          height={200}
          legend="sum"
        />

        <div class="lists">
          <ShareList title="Anwendungen" rows={d.apps} n={d.n_apps} {total} href="#/traffic/apps" color={(r) => catColor(r.cat)} onpick={(r) => pickRow('apps', r)} active={flt.f.app?.v} />
          <ShareList title="Geräte" rows={d.devices} n={d.n_devices} {total} href="#/traffic/devices" onpick={(r) => pickRow('devices', r)} />
          {#if st.hosts}<ShareList title="Ziele" rows={d.hosts} n={d.n_hosts} {total} href="#/traffic/hosts" color={(r) => catColor(r.cat)} onpick={(r) => pickRow('hosts', r)} active={flt.f.host?.v} />{/if}
          <ShareList title="Kategorien" rows={d.cats} n={d.n_cats} {total} color={(r) => catColor(r.key)} onpick={(r) => pickRow('cats', r)} active={flt.f.cat?.v} />
          <ShareList title="Länder" rows={countries} n={d.n_countries} {total} onpick={(r) => pickRow('countries', r)} active={flt.f.cc?.v} can={(r) => !!r.key} />
          <ShareList title="Wege" rows={d.exits} n={d.n_exits} {total} onpick={(r) => pickRow('exits', r)} active={flt.f.exit?.v} />
          <ShareList title="Protokolle" rows={d.protos} n={d.n_protos} {total} onpick={(r) => pickRow('protos', r)} active={flt.f.proto?.v} />
        </div>
      {/if}
    </div>
  {:else if tab === 'hosts' && !st.hosts && !d.hosts.length}
    <div class="card empty"><h3>Zielnamen werden nicht gespeichert</h3><p>Du kannst das in den Einstellungen unter „Verkehrsanalyse“ ändern.</p></div>
  {:else}
    <div class="card">
      <div class="card-head hd">
        <h3 class="grow">{{ devices: 'Geräte', users: 'Nutzer', apps: 'Anwendungen', hosts: 'Ziele' }[dim]} <span class="muted small" style="font-weight:400">{fmtNum(q ? rows.length : d['n_' + dim])}</span></h3>
        <div class="row wrap" style="gap:8px">
          {#if tab === 'devices'}
            <div class="segmented sm">
              <button class:active={!byUser} onclick={() => (byUser = false)}>Je Gerät</button>
              <button class:active={byUser} onclick={() => (byUser = true)}>Je Nutzer</button>
            </div>
          {/if}
          <SearchInput bind:value={q} width="220px" />
          <select class="input sm" bind:value={sort} aria-label="Sortierung">
            <option value="sum">nach Datenmenge</option>
            <option value="down">nach Download</option>
            <option value="up">nach Upload</option>
            <option value="conns">nach Verbindungen</option>
            <option value="name">nach Name</option>
          </select>
        </div>
      </div>
      <div class="table-wrap">
        <table class="table mcards">
          <thead>
            <tr>
              <th>Name</th>
              {#if tab !== 'devices'}<th>Kategorie</th>{/if}
              <th style="width:22%">Anteil</th>
              <th class="right">Download</th>
              <th class="right">Upload</th>
              <th class="right">Verbindungen</th>
              <th class="right">{{ devices: 'Anwendungen', users: 'Geräte', apps: 'Geräte', hosts: 'Geräte' }[dim]}</th>
            </tr>
          </thead>
          <tbody>
            {#each shown as r (r.key)}
              {@const v = r.up + r.down}
              <tr>
                <td class="nm">
                  <button class="link" onclick={() => (pickRow(dim, r), go('/traffic'))} title="In der Übersicht danach filtern">{r.name}</button>
                  {#if r.sub}<div class="muted tiny">{r.sub}</div>{/if}
                </td>
                {#if tab !== 'devices'}<td data-label="Kategorie" class="small"><span class="row" style="gap:6px"><span class="sw" style="background:{catColor(r.cat)}"></span>{catName(r.cat)}</span></td>{/if}
                <td data-label="Anteil" class="fill"><span class="row" style="gap:8px"><span class="track"><span style="width:{pct(v)}%;{tab !== 'devices' ? `background:${catColor(r.cat)}` : ''}"></span></span><span class="tiny muted nowrap">{pct(v).toLocaleString('de-DE', { minimumFractionDigits: 1, maximumFractionDigits: 1 })} %</span></span></td>
                <td data-label="Download" class="right nowrap num">{bytes(r.down)}</td>
                <td data-label="Upload" class="right nowrap num">{bytes(r.up)}</td>
                <td data-label="Verbindungen" class="right num">{fmtNum(r.conns)}</td>
                <td data-label={{ devices: 'Anwendungen', users: 'Geräte', apps: 'Geräte', hosts: 'Geräte' }[dim]} class="right num">{fmtNum(r.n || 0)}</td>
              </tr>
            {:else}
              <tr><td colspan="7"><div class="empty small">Nichts gefunden</div></td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if rows.length > 100}<div class="card-pad"><button class="btn sm" onclick={() => (more = !more)}>{more ? 'Weniger zeigen' : `Alle ${fmtNum(rows.length)} zeigen`}</button></div>{/if}
      {#if d['n_' + dim] > d[dim].length}<div class="muted tiny card-pad">Geladen sind die {fmtNum(d[dim].length)} größten von {fmtNum(d['n_' + dim])}. Mit einem Filter siehst du die übrigen.</div>{/if}
    </div>
  {/if}
{/if}

<style>
  .gapb {
    margin-bottom: var(--gap);
  }
  .off {
    max-width: 680px;
  }
  .off p,
  .off ul {
    margin: 8px 0 14px;
  }
  .bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 10px;
    margin-bottom: var(--gap);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 280px;
    height: 30px;
    padding: 0 10px;
    border: 1px solid var(--accent);
    border-radius: 15px;
    background: var(--accent-soft);
    color: var(--text);
    font: inherit;
    font-size: var(--fs-sm);
    cursor: pointer;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
    gap: var(--gap);
  }
  .tile {
    display: flex;
    flex-direction: column;
    gap: 2px;
    color: var(--text);
    text-decoration: none;
  }
  .tile b {
    font-size: var(--fs-2xl);
    line-height: 1.25;
    white-space: nowrap;
  }
  .tile[href]:hover {
    border-color: var(--accent);
  }
  .nm {
    min-width: 170px;
  }
  .hd {
    flex-wrap: wrap;
  }
  .hd h3 {
    flex: 1 0 auto;
  }
  .lists {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 320px), 1fr));
    gap: var(--gap);
    align-items: start;
  }
  .sw {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    flex: none;
  }
  .track {
    flex: 1;
    min-width: 40px;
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
  .link {
    padding: 0;
    border: 0;
    background: none;
    color: var(--text);
    font: inherit;
    font-weight: 600;
    text-align: left;
    cursor: pointer;
    overflow-wrap: anywhere;
  }
  .link:hover {
    color: var(--accent);
    text-decoration: underline;
  }
  .num {
    font-variant-numeric: tabular-nums;
  }
</style>
