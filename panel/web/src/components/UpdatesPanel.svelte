<script>
  // Paket-Updates: Panel, Xray, Hysteria2 und Debian-Pakete; dazu die automatischen Updates (unattended-upgrades).
  //   compact: kurze Karte für die Übersicht (mit Link auf Zustand → Updates)
  import Icon from './Icon.svelte';
  import Info from './Info.svelte';
  import Switch from './Switch.svelte';
  import Loading from './Loading.svelte';
  import { get, post, put, run } from '../lib/api.js';
  import { date, ago } from '../lib/format.js';
  import { meta } from '../lib/state.svelte.js';

  let { compact = false } = $props();
  let d = $state(null);
  let busy = $state('');
  let showAll = $state(false);

  async function load() {
    try {
      d = await get('/updates');
    } catch {}
  }
  load();
  $effect(() => {
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  });
  async function check() {
    busy = 'check';
    const r = await run(() => post('/updates/check'));
    busy = '';
    if (r) {
      d = r;
      Object.assign(meta, await get('/meta'));
    }
  }
  async function setAuto(on) {
    if (await run(() => put('/settings', { pkg_refresh: on ? '1' : '0' }), on ? 'Paketlisten werden täglich aktualisiert' : 'Automatisches Aktualisieren aus')) load();
  }
  async function setCheck(on) {
    if (await run(() => put('/settings', { update_check: on ? '1' : '0' }), on ? 'Online-Prüfung eingeschaltet' : 'Online-Prüfung ausgeschaltet')) load();
  }
  async function refresh() {
    busy = 'refresh';
    const r = await run(() => post('/updates/refresh'), 'Paketlisten aktualisiert');
    busy = '';
    if (r) d = r;
  }

  // ---------- automatische Updates ----------
  const MODES = [
    ['0', 'Aus', 'Nichts automatisch einspielen'],
    ['security', 'Sicherheitsupdates', 'Nur Pakete aus Debian-Security (empfohlen)'],
    ['all', 'Alle Debian-Updates', 'Zusätzlich die normalen Fehlerkorrekturen der stabilen Debian-Version'],
  ];
  const au = $derived(d?.auto || { mode: '0', hour: 4 });
  async function saveAuto(patch, msg) {
    if (await run(() => put('/settings', patch), msg)) load();
  }
  async function installNow() {
    busy = 'packages';
    const r = await run(() => post('/updates/packages'), 'Updates werden eingespielt – das kann einige Minuten dauern');
    busy = '';
    if (r) {
      d = r;
      setTimeout(load, 8000);
    }
  }

  const bins = $derived((d?.items || []).filter((i) => i.kind !== 'debian'));
  const debs = $derived((d?.items || []).filter((i) => i.kind === 'debian'));
  const shownDebs = $derived(showAll ? debs : debs.filter((i) => i.security || i.relevant).length ? debs.filter((i) => i.security || i.relevant) : debs.slice(0, 10));
  const pending = $derived(bins.filter((i) => i.available).length + debs.length);
  const HOW = $derived(
    meta.docker
      ? { panel: 'neues Image: docker compose pull && docker compose up -d', binary: 'kommt mit dem nächsten Image', debian: 'kommt mit dem nächsten Image' }
      : { panel: 'Oben „installieren“ (oder wie in der README beschrieben)', binary: 'bash vpn-setup.sh im Container', debian: 'apt full-upgrade im Container' }
  );
</script>

<div class="card">
  <div class="card-head">
    <h3>
      Programme und Pakete
      {#if !compact}
        <Info title="Updates" wide>
          <p>Debian-Pakete spielt der Server auf Wunsch jede Nacht selbst ein (Vorgabe: nur Sicherheitsupdates). Panel, Xray und Hysteria2 bleiben dabei unberührt – das Panel lässt sich oben per Knopf aktualisieren.</p>
          {#if meta.docker}<p><b>Docker:</b> Panel, Xray, Hysteria2 und Debian-Pakete kommen zusammen mit einem neuen Image (<span class="mono">docker compose pull && docker compose up -d</span>).</p>{/if}
          <ul>
            <li><b>Panel:</b> oben mit „installieren“ – mit Wiederherstellungspunkt und automatischem Rücksprung.</li>
            <li><b>Xray, Hysteria2:</b> <span class="mono">bash vpn-setup.sh</span> im Container ausführen (aktualisiert beide).</li>
            <li><b>Debian-Pakete:</b> automatisch oder <span class="mono">apt full-upgrade</span> im Container. Gezählt wird, was in den Paketlisten steht – die aktualisiert Debian meist selbst (apt-daily), sonst „Paketlisten aktualisieren“.</li>
            <li>Das WireGuard-Kernelmodul liegt auf dem Proxmox-Host und lässt sich aus dem Container nicht prüfen.</li>
          </ul>
        </Info>
      {/if}
    </h3>
    {#if d}
      {#if !d.checked}<span class="badge muted">{d.busy ? 'prüft …' : 'noch nicht geprüft'}</span>
      {:else if pending}<span class="badge {d.security ? 'bad' : 'warn'}">{pending}{d.security ? ` · ${d.security} Sicherheit` : ''}</span>{:else}<span class="badge ok">aktuell</span>{/if}
    {/if}
    {#if compact}<span class="grow"></span><a href="#/system/updates" class="small">Details</a>{/if}
  </div>
  {#if !d}
    <Loading bare />
  {:else if compact}
    <div class="list">
      {#each bins as i}
        <div class="item">
          <span class="dot" class:on={!i.available && i.latest} class:warn={i.available}></span>
          <span class="grow small strong">{i.name}</span>
          <span class="small mono">{i.installed}{#if i.available}&nbsp;→ <b>{i.latest}</b>{/if}</span>
        </div>
      {/each}
      <div class="item">
        <span class="dot" class:on={d.checked && !debs.length} class:warn={debs.length && !d.security} class:bad={d.security}></span>
        <span class="grow small strong">Debian-Pakete</span>
        <span class="small">{!d.checked ? 'noch nicht geprüft' : debs.length ? `${debs.length} aktualisierbar${d.security ? `, ${d.security} Sicherheit` : ''}` : 'aktuell'}</span>
      </div>
    </div>
    <div class="card-pad tiny muted" style="padding-top:0">Geprüft {d.checked ? ago(d.checked) : '–'}{#if d.lists_at}&nbsp;· Paketlisten von {date(d.lists_at, true)}{/if}</div>
  {:else}
    <div class="card-pad stack-sm">
      <div class="row wrap" style="gap:8px">
        <button class="btn" onclick={check} disabled={!!busy || !!d.busy}><Icon name="refresh" size={15} /> {busy === 'check' ? 'Prüfe …' : 'Jetzt prüfen'}</button>
        <button class="btn" onclick={refresh} disabled={!!busy || !!d.busy} title="apt-get update: lädt nur die Paketlisten neu, installiert nichts"><Icon name="download" size={15} /> {busy === 'refresh' ? 'Lade Paketlisten …' : 'Paketlisten aktualisieren'}</button>
        <span class="grow"></span>
        <span class="small muted">Geprüft {d.checked ? date(d.checked, true) : '–'}{#if d.lists_at}&nbsp;· Paketlisten von {date(d.lists_at, true)}{/if}</span>
      </div>
      <div data-setting="update_check"><Switch checked={!d.disabled} onchange={setCheck}>Alle 12 Stunden auf GitHub nach neuen Versionen suchen (Panel, Xray, Hysteria2)</Switch></div>
      <div data-setting="pkg_refresh"><Switch checked={d.auto_lists} onchange={setAuto}>Debian-Paketlisten täglich aktualisieren (installiert nichts)</Switch></div>
      {#if d.disabled}<div class="notice small"><Icon name="info" size={16} /><span>Die Online-Prüfung ist ausgeschaltet – neue Versionen von Panel, Xray und Hysteria2 werden nicht abgefragt. Debian-Pakete prüft das Panel trotzdem.</span></div>{/if}
      {#if d.dry_run}<div class="notice warn small"><Icon name="alert" size={16} /><span>Testmodus – Beispielwerte.</span></div>{/if}
      {#each d.errors || [] as e}<div class="notice bad small"><Icon name="alert" size={16} /><span>{e}</span></div>{/each}
      {#if d.refresh_error}<div class="notice bad small"><Icon name="alert" size={16} /><span>Paketlisten: {d.refresh_error}</span></div>{/if}
    </div>
    {#if !au.docker}
      <div class="autobox" data-setting="pkg_auto">
        <div class="row wrap" style="gap:8px 12px">
          <strong class="small"><Icon name="shield" size={15} /> Automatisch einspielen</strong>
          <div class="segmented sm">
            {#each MODES as [v, l, t]}<button class:active={au.mode === v} title={t} onclick={() => saveAuto({ pkg_auto: v }, v === '0' ? 'Automatische Updates aus' : 'Automatische Updates an')}>{l}</button>{/each}
          </div>
          {#if au.mode !== '0'}
            <label class="row small muted" style="gap:6px">täglich ab
              <select class="input" style="width:auto" value={au.hour} onchange={(e) => saveAuto({ pkg_auto_hour: e.currentTarget.value }, 'Uhrzeit gespeichert')}>
                {#each Array(24) as _, h}<option value={h}>{String(h).padStart(2, '0')}:00</option>{/each}
              </select>
            </label>
          {/if}
          <span class="grow"></span>
          <button class="btn sm" onclick={installNow} disabled={!!busy || au.running}><Icon name={au.installed ? 'zap' : 'download'} size={14} /> {au.running || busy === 'packages' ? 'Läuft …' : au.installed ? 'Jetzt einspielen' : 'Einrichten und einspielen'}</button>
        </div>
        {#if !au.installed}
          <div class="notice warn small"><Icon name="alert" size={16} /><span>Das Debian-Paket „unattended-upgrades“ fehlt noch – „Einrichten“ installiert es (oder <span class="mono">bash vpn-setup.sh</span>). Vorher wird nichts automatisch eingespielt.</span></div>
        {/if}
        {#if au.last}
          <div class="small">
            {#if au.last.state === 'ok'}<span class="badge ok">eingespielt</span> {date(au.last.at, true)}: <span class="mono tiny">{au.last.packages?.join(', ')}</span>
            {:else if au.last.state === 'none'}<span class="badge ok">geprüft</span> {date(au.last.at, true)}: alles war aktuell
            {:else if au.last.state === 'error'}<span class="badge bad">fehlgeschlagen</span> {date(au.last.at, true)}: {au.last.error}. Einzelheiten: <span class="mono tiny">/var/log/unattended-upgrades/</span>
            {:else}<span class="badge">läuft</span> seit {date(au.last.at, true)}{/if}
          </div>
        {:else if au.installed}
          <div class="small muted">Noch kein automatischer Lauf.</div>
        {/if}
        {#if au.stale?.length}
          <div class="notice small"><Icon name="refresh" size={16} /><span>Diese Dienste laufen noch mit der alten Fassung einer aktualisierten Bibliothek, bis sie neu starten (trennt kurz deren Verbindungen): <span class="mono tiny">systemctl restart {au.stale.join(' ')}</span></span></div>
        {/if}
        <div class="tiny muted">Der Server startet dabei nie von selbst neu. Dienste wie nginx oder OpenVPN können beim Update kurz neu starten. Geänderte Konfigurationsdateien bleiben erhalten.</div>
      </div>
    {/if}
    <div class="table-wrap">
      <table class="table">
        <thead><tr><th>Programm</th><th>Installiert</th><th>Neueste</th><th>Einspielen</th></tr></thead>
        <tbody>
          {#each bins as i}
            <tr>
              <td class="strong">{i.name}</td>
              <td class="mono small">{i.installed || '–'}</td>
              <td class="mono small">
                {#if !i.latest}<span class="muted">unbekannt</span>
                {:else if i.available}<span class="badge warn">{i.latest}</span>{#if i.url}&nbsp;<a href={i.url} target="_blank" rel="noopener noreferrer" class="tiny">Änderungen</a>{/if}
                {:else}<span class="badge ok">aktuell</span>{/if}
              </td>
              <td class="small muted">{i.available ? HOW[i.kind] : ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <div class="card-head" style="border-top:1px solid var(--border)">
      <h3 class="small">Debian-Pakete {#if debs.length}<span class="muted">({debs.length})</span>{/if}</h3>
      {#if debs.length && !meta.docker}<span class="small muted">{#if au.installed && au.mode === 'all'}kommen automatisch{:else}{au.installed && au.mode === 'security' ? 'Sicherheit automatisch, der Rest mit ' : 'Einspielen: '}<span class="mono">apt full-upgrade</span> im Container{/if}</span>{/if}
    </div>
    <div class="table-wrap">
      <table class="table">
        <tbody>
          {#each shownDebs as i (i.name)}
            <tr>
              <td><span class="mono small strong">{i.name}</span>{#if i.security}&nbsp;<span class="badge bad">Sicherheit</span>{/if}{#if i.relevant}&nbsp;<span class="badge">vom Panel genutzt</span>{/if}</td>
              <td class="mono tiny muted">{i.installed}</td>
              <td class="mono tiny">→ {i.latest}</td>
              <td class="tiny muted">{i.source}</td>
            </tr>
          {:else}
            <tr><td class="empty small">{#if d.checked}<Icon name="check" size={15} /> Alle Debian-Pakete sind aktuell (laut Paketlisten).{:else}Noch nicht geprüft – „Jetzt prüfen“ oder ein paar Sekunden warten.{/if}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if debs.length > shownDebs.length || showAll}
      <div class="card-pad" style="padding-top:8px"><button class="btn sm ghost" onclick={() => (showAll = !showAll)}>{showAll ? 'Nur wichtige zeigen' : `Alle ${debs.length} Pakete zeigen`}</button></div>
    {/if}
  {/if}
</div>

<style>
  .autobox {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding: 12px var(--pad-x);
    border-top: 1px solid var(--border);
    background: var(--panel-2);
  }
  .autobox strong {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .list {
    display: flex;
    flex-direction: column;
    padding: 6px;
  }
  .item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 7px 12px;
  }
</style>
