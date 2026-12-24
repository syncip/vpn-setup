<script>
  // Einstellungen → Allgemein
  import SettingsCard from '../../components/SettingsCard.svelte';
  import Setting from '../../components/Setting.svelte';
  import SaveBar from '../../components/SaveBar.svelte';
  import Switch from '../../components/Switch.svelte';
  import Loading from '../../components/Loading.svelte';
  import Picker from '../../components/Picker.svelte';
  import Icon from '../../components/Icon.svelte';
  import { userItems } from '../../lib/pick.js';
  import { get, put, run } from '../../lib/api.js';
  import { form } from '../../lib/form.svelte.js';
  import { meta } from '../../lib/state.svelte.js';

  const KEYS = ['server_host', 'panel_host', 'sub_host', 'profile_title', 'sub_update_interval', 'session_hours', 'trust_cloudflare', 'collect_interval', 'traffic_retention', 'exit_speedtest', 'dpi_enabled', 'dpi_hosts', 'dpi_days', 'dpi_skip', 'out_interface', 'public_port', 'xray_api'];
  const f = form();
  const pick = (all) => Object.fromEntries(KEYS.map((k) => [k, all[k] ?? '']));
  get('/settings').then((r) => f.load(pick(r)));

  // Verkehrsanalyse: ausgenommene Nutzer (dpi_skip = IDs mit Komma)
  let users = $state([]);
  get('/users').then((r) => (users = r.users || r || [])).catch(() => {});
  const skip = $derived((f.v?.dpi_skip || '').split(',').filter(Boolean).map(Number));
  const setSkip = (ids) => (f.v.dpi_skip = ids.sort((a, b) => a - b).join(','));
  async function save() {
    const r = await run(() => put('/settings', f.data()), 'Einstellungen gespeichert');
    if (!r) return;
    f.load(pick(r));
    Object.assign(meta, await get('/meta'));
  }
</script>

{#snippet text(k, label, help, placeholder = '', info = undefined)}
  <Setting id={k} for="s-{k}" {label} {help} {info}><input id="s-{k}" class="input" bind:value={f.v[k]} {placeholder} autocomplete="off" spellcheck="false" /></Setting>
{/snippet}
{#snippet num(k, label, unit, help)}
  <Setting id={k} for="s-{k}" {label} {help}>
    <div class="input-group"><input id="s-{k}" class="input" inputmode="numeric" bind:value={f.v[k]} /><span class="suffix">{unit}</span></div>
  </Setting>
{/snippet}

{#if !f.v}
  <Loading />
{:else}
  <div class="stack">
    <SettingsCard title="Adressen" desc="Unter welchen Namen Server, Panel und Abo erreichbar sind">
      {@render text('server_host', 'Server-Adresse', 'Domain ohne Cloudflare-Proxy oder öffentliche IP. Steht in allen Links und Konfigurationen.', 'vpn.example.org')}
      {@render text('panel_host', 'Panel-Domain', 'Leer = Webinterface nur per IP und Port.', 'panel.example.org', 'Mit Domain ist das Panel zusätzlich über nginx auf Port 443 erreichbar, z. B. hinter Cloudflare.')}
      {@render text('sub_host', 'Abo-Domain', 'Leer = über die Panel-Domain unter /sub/ bzw. per IP und Port.', 'sub.example.org', 'Abo-Links haben dann die Form https://<abo-domain>/<token>.')}
    </SettingsCard>

    <SettingsCard title="Abo in der App" desc="Was v2RayTun und andere Apps vom Abo-Link bekommen">
      {@render text('profile_title', 'Name in der App', 'Titel des Abos.')}
      {@render num('sub_update_interval', 'Abo-Aktualisierung', 'Stunden', 'Wie oft die App das Abo neu lädt.')}
    </SettingsCard>

    <SettingsCard title="Anmeldung am Panel">
      {@render num('session_hours', 'Anmeldung gültig', 'Stunden', 'Danach ist eine neue Anmeldung nötig.')}
      <Setting id="trust_cloudflare" label="Besucher-IP von Cloudflare übernehmen" help="Nötig, wenn das Panel hinter dem Cloudflare-Proxy steht (Kopfzeile CF-Connecting-IP)." inline>
        <Switch label="Besucher-IP von Cloudflare übernehmen" checked={f.v.trust_cloudflare === '1'} onchange={(on) => (f.v.trust_cloudflare = on ? '1' : '0')} />
      </Setting>
    </SettingsCard>

    <SettingsCard title="Statistik und Messung">
      {@render num('collect_interval', 'Statistik-Intervall', 'Sekunden', 'Wie oft Verkehr und Limits ausgewertet werden.')}
      {@render num('traffic_retention', 'Verlauf aufbewahren', 'Tage', 'Ältere Werte löscht das Panel.')}
      {@render num('exit_speedtest', 'Geschwindigkeitstest der Ausgänge', 'Minuten', '0 = aus. Jeder Test lädt 5 MB über den Ausgang.')}
    </SettingsCard>

    <SettingsCard title="Verkehrsanalyse" desc="Welche Geräte welche Anwendungen und Ziele nutzen. Informiere deine Nutzer, bevor du einschaltest.">
      <Setting id="dpi_enabled" label="Verkehrsanalyse" help="Liest den Anfang jeder Verbindung mit, speichert aber keine Inhalte. Beim Umschalten startet Xray einmal neu." inline>
        <Switch label="Verkehrsanalyse" checked={f.v.dpi_enabled === '1'} onchange={(on) => (f.v.dpi_enabled = on ? '1' : '0')} />
      </Setting>
      <Setting id="dpi_hosts" label="Zielnamen speichern" help="Aus = nur Anwendung, Land und Weg, keine Domains." inline>
        <Switch label="Zielnamen speichern" checked={f.v.dpi_hosts !== '0'} onchange={(on) => (f.v.dpi_hosts = on ? '1' : '0')} />
      </Setting>
      {@render num('dpi_days', 'Aufzeichnung aufbewahren', 'Tage', 'Ältere Werte löscht das Panel.')}
      <Setting id="dpi_skip" label="Ausgenommene Nutzer" help="Ihr Verkehr wird nicht ausgewertet. Verbrauch und Limits gelten weiter.">
        <div class="stack-sm">
          <Picker items={userItems(users.filter((u) => !skip.includes(u.id)))} placeholder="Nutzer ausnehmen …" keep={false} onpick={(it) => setSkip([...skip, it.value])} />
          {#if skip.length}
            <div class="row wrap" style="gap:6px">
              {#each skip as id (id)}
                <button class="badge" style="border:0;cursor:pointer;font:inherit;font-size:var(--fs-sm)" onclick={() => setSkip(skip.filter((x) => x !== id))} title="Wieder auswerten">{users.find((u) => u.id === id)?.name || `Nutzer ${id}`} <Icon name="x" size={12} /></button>
              {/each}
            </div>
          {/if}
        </div>
      </Setting>
    </SettingsCard>

    <SettingsCard title="Technik" desc="Nur ändern, wenn der Server anders aufgebaut ist als vom Setup-Script vorgesehen">
      {@render text('out_interface', 'Ausgehende Schnittstelle', 'Netzwerkkarte ins Internet, z. B. eth0 oder ens3.')}
      {@render text('public_port', 'Öffentlicher TCP-Port', 'Port des nginx-Verteilers für Panel, Abo und VLESS.')}
      {@render text('xray_api', 'Xray-API', 'Interne Adresse der Xray-Statistik.')}
    </SettingsCard>
    <SaveBar form={f} onsave={save} />
  </div>
{/if}
