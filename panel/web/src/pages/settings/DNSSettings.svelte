<script>
  // Einstellungen → DNS: Auflösung, DNS-Server (mit Automatik und Speedtest), Protokoll, Zwischenspeicher
  import SettingsCard from '../../components/SettingsCard.svelte';
  import Setting from '../../components/Setting.svelte';
  import SaveBar from '../../components/SaveBar.svelte';
  import Switch from '../../components/Switch.svelte';
  import Loading from '../../components/Loading.svelte';
  import Icon from '../../components/Icon.svelte';
  import { confirmDialog } from '../../components/Confirm.svelte';
  import { get, post, put, run } from '../../lib/api.js';
  import { ago } from '../../lib/format.js';
  import { form } from '../../lib/form.svelte.js';
  import { srvName } from '../../lib/dns.js';

  let d = $state(null);
  const f = form();
  function fill() {
    const s = d.settings;
    f.load({
      enabled: s.enabled === '1',
      upstream: s.upstream,
      log_days: Number(s.log_days),
      cache_size: Number(s.cache_size ?? 50000),
      ttl_min: Number(s.ttl_min || 0),
      ttl_max: Number(s.ttl_max || 86400),
      nocache: s.nocache || '',
      strategy: s.strategy || 'order',
      resolver: s.resolver || 'upstream',
      auto: s.auto === '1',
      auto_hours: Number(s.auto_hours || 24),
      auto_count: Number(s.auto_count || 2),
    });
  }
  // keep: ungespeicherte Änderungen im Formular behalten
  async function load(keep = false) {
    d = await get('/dns');
    if (!keep) fill();
  }
  load();
  async function save() {
    const body = f.data();
    if (body.log_days === 0 && Number(d.settings.log_days) > 0) {
      if (!(await confirmDialog({ title: 'Protokoll abschalten?', text: 'Das vorhandene DNS-Protokoll wird gelöscht.', ok: 'Abschalten', danger: true }))) return;
    }
    if (await run(() => put('/dns/settings', body), 'Einstellungen gespeichert')) await load();
  }

  const STRATEGY = [
    ['order', 'Reihenfolge', 'Der erste Server antwortet; die weiteren nur, wenn er ausfällt.'],
    ['fastest', 'Schnellster', 'Zuerst der Server mit der besten gemessenen Antwortzeit (wird laufend gemessen).'],
    ['roundrobin', 'Reihum', 'Anfragen gleichmäßig verteilen – keiner der Anbieter sieht alles. Deutlich langsamere Server setzen aus.'],
    ['parallel', 'Parallel', 'An bis zu drei Server gleichzeitig, die erste Antwort gilt – am schnellsten, mehr Last.'],
  ];
  // Auswahllisten; ein anderer gespeicherter Wert kommt als eigener Eintrag dazu
  const TTLS = [
    [0, 'wie vom Server'],
    [30, '30 Sekunden'],
    [60, '1 Minute'],
    [300, '5 Minuten'],
    [600, '10 Minuten'],
    [1800, '30 Minuten'],
    [3600, '1 Stunde'],
    [21600, '6 Stunden'],
    [86400, '1 Tag'],
  ];
  const CACHES = [[0, 'aus'], ...[5000, 20000, 50000, 100000, 250000].map((v) => [v, `${v.toLocaleString('de-DE')} Antworten`])];
  const DAYS = [[0, 'nicht protokollieren'], ...[1, 3, 7, 14, 30, 90].map((v) => [v, v === 1 ? '1 Tag' : `${v} Tage`])];
  const HOURS = [
    [1, 'stündlich'],
    [6, 'alle 6 Stunden'],
    [12, 'alle 12 Stunden'],
    [24, 'täglich'],
    [72, 'alle 3 Tage'],
    [168, 'wöchentlich'],
  ];
  const withOwn = (list, v, unit) => (list.some((x) => x[0] === v) ? list : [...list, [v, `${v} ${unit}`]]);

  // ---------- Speedtest und Liste der Server ----------
  let speed = $state(null);
  let busy = $state('');
  async function runSpeed() {
    busy = 'speed';
    const r = await run(() => post('/dns/speedtest', {}));
    busy = '';
    if (r) speed = r.results;
  }
  const cands = $derived(
    (d?.settings.candidates || '')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const i = l.indexOf(' ');
        return i < 0 ? { addr: l, name: l } : { addr: l.slice(0, i), name: l.slice(i + 1) };
      }),
  );
  const candSet = $derived(new Set(cands.map((c) => c.addr)));
  let nc = $state({ addr: '', name: '' });
  async function saveCands(list, msg) {
    const text = list.map((c) => `${c.addr} ${c.name}`).join('\n');
    if (!(await run(() => put('/dns/settings', { candidates: text }), msg))) return false;
    await load(true);
    return true;
  }
  async function addCand() {
    const addr = nc.addr.trim();
    if (addr && (await saveCands([...cands, { addr, name: nc.name.trim() || addr }], 'Server hinzugefügt'))) nc = { addr: '', name: '' };
  }
  async function dropCand(addr) {
    if ((await saveCands(cands.filter((c) => c.addr !== addr), 'Server entfernt')) && speed) speed = speed.filter((x) => x.addr !== addr || x.current);
  }
  async function resetCands() {
    if (!(await confirmDialog({ title: 'Liste zurücksetzen?', text: 'Die eingebaute Liste bekannter DNS-Server wird wiederhergestellt.', ok: 'Zurücksetzen' }))) return;
    if (await run(() => put('/dns/settings', { candidates: '' }), 'Liste zurückgesetzt')) load(true);
  }
  const isLocal = (a) => a.startsWith('127.') || a.startsWith('[::1]');
  function useServers(n) {
    f.v.upstream = speed
      .filter((x) => x.ok)
      .slice(0, n)
      .map((x) => x.addr)
      .join(', ');
  }
  async function autoNow() {
    busy = 'auto';
    const r = await run(() => post('/dns/auto', {}));
    busy = '';
    if (r) load();
  }
  const when = (ts) => (ago(ts) === 'online' ? 'gerade eben' : ago(ts));
</script>

{#snippet options(list)}{#each list as [v, l]}<option value={v}>{l}</option>{/each}{/snippet}

{#if !f.v}
  <Loading />
{:else}
  {@const unbound = f.v.resolver === 'unbound'}
  <div class="stack">
    <SettingsCard title="Panel-DNS" desc="Eigener DNS-Server für WireGuard- und OpenVPN-Geräte">
      {#snippet info()}
        <p>DNS-Anfragen dieser Geräte gehen an das Panel – egal, welchen DNS-Server das Gerät eingetragen hat. Configs mit DNS „auto“ (Vorgabe) nennen die Tunneladresse des Servers.</p>
        <p>Bei bestehenden Geräten mit eigenem DNS-Eintrag (z. B. 1.1.1.1) schalten Browser gern auf verschlüsseltes DNS um – dann die Config neu herunterladen bzw. den DNS des Servers auf „auto“ stellen.</p>
      {/snippet}
      <Setting id="dns_enabled" label="Panel-DNS verwenden" help="Ohne ihn wirken Filter, SmartDNS und Protokoll nicht." inline><Switch label="Panel-DNS verwenden" bind:checked={f.v.enabled} /></Setting>
      <Setting id="dns_log_days" for="dns-days" label="Protokoll aufbewahren" help="Jede Anfrage mit Gerät, Domain und Ergebnis.">
        <select id="dns-days" class="input" bind:value={f.v.log_days}>{@render options(withOwn(DAYS, f.v.log_days, 'Tage'))}</select>
      </Setting>
    </SettingsCard>

    <SettingsCard title="Auflösung" desc="Wer die Namen in Adressen übersetzt">
      <Setting id="dns_resolver" label="Auflösen über">
        {#snippet info()}
          <p><b>Öffentliche DNS-Server</b> (z. B. Cloudflare, Quad9): schnell, weil sie fast alles schon im Speicher haben – der Anbieter sieht aber alle Namen, die der Server nachfragt.</p>
          <p><b>Unbound</b> läuft auf dem Server selbst und fragt die zuständigen Nameserver direkt (rekursiv, mit DNSSEC-Prüfung). Kein Anbieter sieht die Anfragen gesammelt; der erste Abruf eines Namens dauert etwas länger, danach antwortet der Speicher. Die DNS-Server darunter springen ein, falls Unbound nicht antwortet.</p>
          <p><b>Geräte mit Ausgangsgruppe</b> (ganzer Verkehr oder Ziel-Regel) bekommen mit Unbound je Gruppe eine eigene Instanz. Sie fragt die Nameserver <b>über den Ausgang der Gruppe</b> – so passen die Antworten zum Land des Ausgangs, und kein DNS verlässt den Server direkt. Ein Kill-Switch verwirft alles, was nicht über den Ausgang ginge. Antwortet die Instanz nicht, springen die DNS-Server der Gruppe ein (ebenfalls über den Ausgang).</p>
        {/snippet}
        <div class="segmented">
          <button class:active={!unbound} onclick={() => (f.v.resolver = 'upstream')}>Öffentliche DNS-Server</button>
          <button class:active={unbound} onclick={() => (f.v.resolver = 'unbound')}>Unbound (selbst auflösen)</button>
        </div>
        {#if unbound && !d.unbound_installed}
          <div class="notice warn small"><Icon name="alert" size={16} /><span>Unbound ist auf dem Server nicht installiert. Das Setup-Script installiert das Paket „unbound“ – bis dahin fragt das Panel die DNS-Server darunter.</span></div>
        {:else if unbound && d.unbound?.on && !d.unbound.ok}
          <div class="notice bad small"><Icon name="alert" size={16} /><span><b>Unbound ausgefallen.</b> {d.unbound.why}</span></div>
        {:else if unbound && d.unbound?.on && !d.dry_run}
          <div class="tiny ok-text">Unbound antwortet{d.unbound.ms ? ` (${d.unbound.ms} ms)` : ''}.</div>
        {/if}
        {#if unbound && d.unbound?.groups?.length}
          <div class="tiny muted">Je Ausgangsgruppe (Anfragen laufen über den Ausgang):</div>
          {#each d.unbound.groups as g}
            <div class="row small" title={g.addr}>
              <Icon name={g.ok ? 'check' : 'alert'} size={13} />
              {#if g.ok}<span>{g.name}</span><span class="tiny muted">{g.ms ? `${g.ms} ms` : ''}</span>{:else}<span class="bad-text">{g.name}:</span><span class="tiny">{g.why}</span>{/if}
            </div>
          {/each}
        {/if}
      </Setting>
      <Setting id="dns_upstream" for="dns-up" label={unbound ? 'Ersatz-DNS-Server' : 'DNS-Server'} help={unbound ? 'Springen ein, falls Unbound nicht antwortet. Mit Komma trennen.' : 'Mit Komma trennen.'} info="Fragt das Panel für Namen ohne Ziel-Regel. Für Ziel-Regeln gelten die DNS-Server der Ausgangsgruppe. Die automatische Wahl kann diese Liste selbst anpassen.">
        <input id="dns-up" class="input mono" bind:value={f.v.upstream} placeholder="1.1.1.1, 9.9.9.9" />
      </Setting>
      <Setting id="dns_strategy" label="Verteilung" help={STRATEGY.find((s) => s[0] === f.v.strategy)?.[2]}>
        {#snippet info()}
          <ul>{#each STRATEGY as [, l, t]}<li><b>{l}:</b> {t}</li>{/each}</ul>
          <p>Gilt auch für die DNS-Server der Ausgangsgruppen.</p>
          <p>Fällt ein Server zu oft aus, pausiert er bei jeder Verteilung und kommt nur noch als letzter dran. Nachgemessen wird im Hintergrund, darauf wartet kein Gerät.</p>
        {/snippet}
        <div class="segmented">
          {#each STRATEGY as [k, l, t]}<button class:active={f.v.strategy === k} title={t} onclick={() => (f.v.strategy = k)}>{l}</button>{/each}
        </div>
        {#if d.upstreams?.length}
          <div class="tiny muted">
            Seit dem Start:
            {#each d.upstreams as u, i}{i ? ' · ' : ' '}{srvName(u.server, d.unbound?.groups)}{u.via ? ` (über „${u.via}“)` : ''} {u.ms} ms{u.fail ? ` (${u.fail} Ausfälle)` : ''}{/each}
          </div>
        {/if}
      </Setting>
      <Setting id="dns_auto" label="Schnellste Server automatisch wählen" help="Misst die Server der Liste unten und trägt die schnellsten ein." inline>
        {#snippet info()}
          <p>Der Server misst regelmäßig alle Server der Liste (wie der Speedtest) und trägt die schnellsten als DNS-Server ein.</p>
          <p>Gewechselt wird nur, wenn die neue Auswahl mindestens 15 % schneller ist oder ein eingestellter Server nicht zuverlässig antwortet – kleine Messschwankungen führen nicht zu ständigem Umschalten. Jeder Wechsel steht unter Ereignisse.</p>
          <p>Mit Unbound gilt die Wahl für die Ersatz-Server.</p>
        {/snippet}
        <Switch label="Schnellste Server automatisch wählen" bind:checked={f.v.auto} />
      </Setting>
      {#if f.v.auto}
        <Setting label="Prüfen und übernehmen">
          <div class="grid cols-2">
            <select class="input" aria-label="Wie oft prüfen" bind:value={f.v.auto_hours}>{@render options(withOwn(HOURS, f.v.auto_hours, 'Stunden'))}</select>
            <select class="input" aria-label="Wie viele übernehmen" bind:value={f.v.auto_count}>{@render options([1, 2, 3, 4].map((n) => [n, n === 1 ? 'den schnellsten' : `die ${n} schnellsten`]))}</select>
          </div>
          <div><button class="btn sm" onclick={autoNow} disabled={!!busy || f.dirty} title={f.dirty ? 'Erst speichern' : ''}><Icon name="refresh" size={14} /> {busy === 'auto' ? 'Misst …' : 'Jetzt prüfen'}</button></div>
          {#if d.auto_last}
            {@const a = d.auto_last}
            <div class="tiny muted">Zuletzt {when(a.at)}: {a.reason}{#if a.chosen?.length}&nbsp;– {a.changed ? 'jetzt' : 'beste'}: <span class="mono tiny">{a.chosen.join(', ')}</span>{/if}{#if a.best_ms}&nbsp;(Ø {a.best_ms} ms{a.old_ms ? `, vorher ${a.old_ms} ms` : ''}){/if}</div>
          {/if}
        </Setting>
      {/if}
    </SettingsCard>

    <SettingsCard title="Zwischenspeicher" desc="Bekannte Antworten kommen sofort, ohne einen DNS-Server zu fragen" setting="dns_cache">
      <Setting for="dns-cs" label="Größe" info="So viele Antworten merkt sich das Panel (eine Antwort ≈ 0,2–0,5 KB Arbeitsspeicher). Aus = jede Anfrage geht an die DNS-Server.">
        <select id="dns-cs" class="input" bind:value={f.v.cache_size}>{@render options(withOwn(CACHES, f.v.cache_size, 'Antworten'))}</select>
      </Setting>
      <Setting for="dns-tmin" label="Mindestens merken" info="Manche Dienste geben sehr kurze Gültigkeiten an (z. B. 20 s). Eine Mindestdauer spart Anfragen, kann bei Umzügen aber kurz veraltete Adressen liefern.">
        <select id="dns-tmin" class="input" bind:value={f.v.ttl_min} disabled={!f.v.cache_size}>{@render options(withOwn(TTLS.slice(0, 6), f.v.ttl_min, 's'))}</select>
      </Setting>
      <Setting for="dns-tmax" label="Höchstens merken" info="Auch wenn ein Server längere Gültigkeiten angibt, fragt das Panel spätestens nach dieser Zeit neu.">
        <select id="dns-tmax" class="input" bind:value={f.v.ttl_max} disabled={!f.v.cache_size}>{@render options(withOwn(TTLS.slice(2), f.v.ttl_max, 's'))}</select>
      </Setting>
      <Setting id="dns_nocache" for="dns-nc" label="Nie zwischenspeichern" help="Eine Domain je Zeile, gilt auch für Unterdomains." info="Diese Domains fragt das Panel jedes Mal neu – z. B. DynDNS-Namen oder Lastverteiler.">
        <textarea id="dns-nc" class="input mono" rows="3" bind:value={f.v.nocache} placeholder="meinname.ddns.net"></textarea>
      </Setting>
    </SettingsCard>

    <SettingsCard title="DNS-Speedtest" desc="Misst vom Server aus eingestellte und bekannte DNS-Server" setting="dns_speedtest">
      {#snippet info()}
        <p>Gemessen wird direkt vom Server, nicht über Ausgangsgruppen:</p>
        <ul>
          <li><b>Bekannte Namen:</b> Median über 24 Anfragen nach beliebten Domains – meist aus dem Speicher des Anbieters, also vor allem die Wegzeit.</li>
          <li><b>Neue Namen:</b> zufällige Unterdomains, die der Anbieter erst selbst nachfragen muss.</li>
        </ul>
        <p>Das Panel speichert Antworten selbst zwischen – nach dem ersten Abruf zählt vor allem, wie schnell und zuverlässig neue Namen kommen.</p>
      {/snippet}
      {#snippet badge()}<button class="btn" onclick={runSpeed} disabled={!!busy}><Icon name="gauge" size={15} /> {busy === 'speed' ? 'Misst … (bis ~20 s)' : 'Testen'}</button>{/snippet}
      <Setting label="Getestete Server" help="{cands.length} Server, {d.settings.candidates_custom ? 'eigene Liste' : 'eingebaute Liste'}. Änderungen gelten sofort." info="Diese Server misst der Speedtest und aus ihnen wählt die Automatik. Die eingestellten DNS-Server und Unbound (falls installiert) werden immer mitgemessen." wide>
        <div class="chips">
          {#each cands as c (c.addr)}
            <span class="chip">{c.name}{#if c.name !== c.addr}&nbsp;<span class="mono tiny muted">{c.addr}</span>{/if}<button type="button" title="Aus der Liste entfernen" aria-label="{c.name} entfernen" onclick={() => dropCand(c.addr)} disabled={cands.length < 2}><Icon name="x" size={12} /></button></span>
          {/each}
        </div>
        <div class="row wrap">
          <input class="input mono grow" aria-label="Adresse" bind:value={nc.addr} placeholder="IP, z. B. 9.9.9.10" onkeydown={(e) => e.key === 'Enter' && addCand()} />
          <input class="input grow" aria-label="Name" bind:value={nc.name} placeholder="Name (optional)" onkeydown={(e) => e.key === 'Enter' && addCand()} />
          <button class="btn" onclick={addCand} disabled={!nc.addr.trim()}><Icon name="plus" size={15} /> Hinzufügen</button>
          {#if d.settings.candidates_custom}<button class="btn ghost" onclick={resetCands}>Eingebaute Liste</button>{/if}
        </div>
      </Setting>
      {#if speed}
        <div class="table-wrap top">
          <table class="table">
            <thead><tr><th>Server</th><th class="right">Bekannte Namen</th><th class="right">Neue Namen</th><th class="right">Antworten</th><th></th></tr></thead>
            <tbody>
              {#each speed as x, i}
                <tr class:best={i < 2 && x.ok}>
                  <td>
                    <span class="strong">{x.name}</span> <span class="mono tiny muted">{x.addr}</span>
                    {#if x.current}<span class="badge accent">eingestellt</span>{/if}
                    {#if x.note}<div class="tiny muted">{x.note}</div>{/if}
                  </td>
                  <td class="right">{x.ok ? `${x.median} ms` : '–'}</td>
                  <td class="right">{x.ok ? `${x.uncached} ms` : '–'}</td>
                  <td class="right" class:bad-text={x.ok < x.total}>{x.ok ? `${x.ok}/${x.total}` : 'keine'}</td>
                  <td class="right">{#if candSet.has(x.addr) && !isLocal(x.addr)}<button class="btn sm icon ghost danger" title="Aus der Liste entfernen" aria-label="Entfernen" onclick={() => dropCand(x.addr)}><Icon name="trash" size={15} /></button>{/if}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        <Setting label="Schnellste als DNS-Server eintragen" help="Danach speichern." inline>
          <div class="row"><button class="btn sm" onclick={() => useServers(2)}>Die 2 schnellsten</button><button class="btn sm" onclick={() => useServers(3)}>Die 3 schnellsten</button></div>
        </Setting>
      {/if}
    </SettingsCard>
    <SaveBar form={f} onsave={save} />
  </div>
{/if}

<style>
  .top {
    border-top: 1px solid var(--border);
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 1px 4px 1px 9px;
    font-size: var(--fs-sm);
  }
  .chip button {
    border: 0;
    background: none;
    cursor: pointer;
    color: var(--text-2);
    display: inline-flex;
    padding: 2px;
  }
  .chip button:hover:not(:disabled) {
    color: var(--bad);
  }
  tr.best td {
    background: var(--ok-soft);
  }
</style>
