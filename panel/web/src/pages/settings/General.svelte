<script>
  // Einstellungen → Allgemein
  import SettingsCard from '../../components/SettingsCard.svelte';
  import Setting from '../../components/Setting.svelte';
  import SaveBar from '../../components/SaveBar.svelte';
  import Switch from '../../components/Switch.svelte';
  import Loading from '../../components/Loading.svelte';
  import { get, put, run } from '../../lib/api.js';
  import { form } from '../../lib/form.svelte.js';
  import { meta } from '../../lib/state.svelte.js';

  const KEYS = ['server_host', 'panel_host', 'sub_host', 'profile_title', 'sub_update_interval', 'session_hours', 'trust_cloudflare', 'collect_interval', 'traffic_retention', 'exit_speedtest', 'out_interface', 'public_port', 'xray_api'];
  const f = form();
  const pick = (all) => Object.fromEntries(KEYS.map((k) => [k, all[k] ?? '']));
  get('/settings').then((r) => f.load(pick(r)));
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

    <SettingsCard title="Technik" desc="Nur ändern, wenn der Server anders aufgebaut ist als vom Setup-Script vorgesehen">
      {@render text('out_interface', 'Ausgehende Schnittstelle', 'Netzwerkkarte ins Internet, z. B. eth0 oder ens3.')}
      {@render text('public_port', 'Öffentlicher TCP-Port', 'Port des nginx-Verteilers für Panel, Abo und VLESS.')}
      {@render text('xray_api', 'Xray-API', 'Interne Adresse der Xray-Statistik.')}
    </SettingsCard>
    <SaveBar form={f} onsave={save} />
  </div>
{/if}
