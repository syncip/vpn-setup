<script>
  // Automatische externe Sicherung: Ziel (WebDAV oder SFTP) einrichten, prüfen, jetzt sichern, Dateien am Ziel.
  // Ziel ändern und Dateien herunterladen verlangt das Panel-Passwort (und ggf. 2FA). Ein unbekannter
  // SFTP-Server wird erst nach Vergleich des Fingerabdrucks benutzt.
  import Icon from './Icon.svelte';
  import Info from './Info.svelte';
  import Loading from './Loading.svelte';
  import Modal from './Modal.svelte';
  import Switch from './Switch.svelte';
  import Confirmed, { ready, noCreds } from './Confirmed.svelte';
  import { confirmDialog } from './Confirm.svelte';
  import { get, post, put, del, run, postFile } from '../lib/api.js';
  import { date, bytes, ago } from '../lib/format.js';
  import { toast } from '../lib/state.svelte.js';

  let { minPassword = 12 } = $props();

  let d = $state(null);
  let files = $state(null);
  let busy = $state('');
  async function load() {
    d = await get('/backup/remote');
  }
  load().catch(() => {});
  // solange eine Übertragung läuft, nachsehen
  $effect(() => {
    if (!d?.running) return;
    const t = setInterval(async () => {
      await load().catch(() => {});
      if (!d.running) {
        if (d.state.error) toast(`Externe Sicherung fehlgeschlagen: ${d.state.error}`, 'error');
        else toast('Externe Sicherung übertragen');
        if (files) loadFiles();
      }
    }, 1500);
    return () => clearInterval(t);
  });

  // ---------- Einrichten ----------
  let open = $state(false);
  let c = $state(null);
  let sec = $state({ password: '', encrypt: '', again: '' });
  let creds = $state(noCreds());
  function edit() {
    const k = d.config;
    c = { enabled: d.configured ? k.enabled : true, type: k.type || 'webdav', url: k.url || '', host: k.host || '', port: k.port || 22, user: k.user || '', dir: k.dir || '', auth: k.auth || 'password', keep: k.keep || 14 };
    sec = { password: '', encrypt: '', again: '' };
    creds = noCreds();
    open = true;
  }
  const encOk = $derived(sec.encrypt ? sec.encrypt.length >= minPassword && sec.encrypt === sec.again : !!d?.encrypt_set);
  const okForm = $derived(!!c && (c.type === 'webdav' ? !!c.url.trim() : !!c.host.trim() && !!c.user.trim()) && encOk && ready(creds));
  async function save() {
    busy = 'save';
    const config = { ...$state.snapshot(c), port: Number(c.port) || 0, keep: Number(c.keep) || 0 };
    const r = await run(() => put('/backup/remote', { config, password: sec.password, encrypt: sec.encrypt, ...creds }), 'Ziel gespeichert');
    busy = '';
    if (!r) return;
    d = r;
    files = null;
    open = false;
    // mit SSH-Schlüssel muss der öffentliche Teil erst auf den Server – sonst gleich prüfen
    if (config.type !== 'sftp' || config.auth !== 'key') test();
  }
  async function remove() {
    if (!(await confirmDialog({ title: 'Externe Sicherung entfernen?', text: 'Das Panel vergisst Ziel und Zugangsdaten und sichert nicht mehr automatisch dorthin. Die Dateien am Ziel bleiben erhalten.', ok: 'Entfernen', danger: true }))) return;
    const r = await run(() => del('/backup/remote'), 'Externe Sicherung entfernt');
    if (r) {
      d = r;
      files = null;
    }
  }

  // ---------- Prüfen ----------
  let host = $state(''); // Fingerabdruck eines unbekannten Servers
  async function test() {
    busy = 'test';
    const r = await run(() => post('/backup/remote/test'));
    busy = '';
    if (!r) return;
    if (r.fingerprint) host = r.fingerprint;
    else toast(`Ziel erreichbar – ${r.files === 1 ? 'eine Sicherung' : `${r.files} Sicherungen`} vorhanden`);
  }
  async function trust() {
    const r = await run(() => post('/backup/remote/host', { fingerprint: host }), 'Server bestätigt');
    host = '';
    if (r) {
      d = r;
      test();
    }
  }
  async function runNow() {
    const r = await run(() => post('/backup/remote/run'), 'Sicherung gestartet');
    if (r) d = r;
  }

  // ---------- Dateien ----------
  async function loadFiles() {
    busy = 'files';
    const r = await run(() => get('/backup/remote/files'));
    busy = '';
    if (r) files = r.files || [];
  }
  let dl = $state({ name: '', creds: noCreds() });
  async function download() {
    busy = 'download';
    const r = await run(() => postFile(`/backup/remote/files/${encodeURIComponent(dl.name)}/download`, { ...dl.creds }, dl.name));
    busy = '';
    if (r) {
      dl = { name: '', creds: noCreds() };
      toast(`Sicherung gespeichert: ${r.name}`);
    }
  }
  async function copyKey() {
    if (await run(() => navigator.clipboard.writeText(d.public_key))) toast('Schlüssel kopiert');
  }
  const target = $derived(!d?.configured ? '' : d.config.type === 'webdav' ? d.config.url : `${d.config.user}@${d.config.host}${d.config.port === 22 ? '' : ':' + d.config.port}`);
</script>

<div class="card" data-setting="backup_remote">
  <div class="card-head">
    <div class="grow">
      <h3>
        Automatische externe Sicherung
        <Info title="Externe Sicherung" wide>
          <p>Einmal am Tag überträgt das Panel eine verschlüsselte Sicherung an einen Speicher außerhalb des Servers. Fällt der Server aus, spielst du die Datei auf einem neuen ein.</p>
          <ul>
            <li><b>WebDAV:</b> Nextcloud, ownCloud, Synology, Hetzner Storage Box und andere – mit einer Adresse, die mit https:// beginnt.</li>
            <li><b>SFTP:</b> jeder Server mit SSH-Zugang, auch viele NAS-Geräte.</li>
            <li>Verschlüsselt wird vor dem Versand. Der Speicher sieht den Inhalt nicht.</li>
            <li>DNS- und Anmeldeprotokoll sind nicht enthalten.</li>
            <li>Alte Sicherungen löscht das Panel selbst, fremde Dateien im Ordner fasst es nicht an.</li>
            <li>Klappt es nicht, erscheint ein Hinweis auf der Übersicht, und das Panel versucht es stündlich erneut.</li>
          </ul>
        </Info>
      </h3>
      <div class="small muted">Täglich verschlüsselt an ein NAS, eine Cloud oder einen anderen Server</div>
    </div>
    {#if d?.configured}<span class="badge {!d.config.enabled ? 'muted' : d.state.error ? 'bad' : 'ok'}">{!d.config.enabled ? 'aus' : d.state.error ? 'gestört' : 'an'}</span>{/if}
  </div>
  {#if !d}
    <Loading bare />
  {:else if !d.configured}
    <div class="empty">
      <h3>Noch kein Ziel eingerichtet</h3>
      <p>Bisher liegen Sicherungen nur auf diesem Server. Fällt er aus, sind sie mit weg.</p>
      <button class="btn primary" onclick={edit}><Icon name="plus" size={16} /> Ziel einrichten</button>
    </div>
  {:else}
    <div class="card-pad stack">
      {#if d.state.error}<div class="notice bad"><Icon name="alert" /><div><b>Letzter Versuch fehlgeschlagen</b> ({ago(d.state.try)}): {d.state.error}</div></div>{/if}
      <dl class="kv">
        <dt>Ziel</dt>
        <dd>{d.config.type === 'webdav' ? 'WebDAV' : 'SFTP'} · <span class="mono">{target}</span>{#if d.config.dir}&nbsp;· Ordner <span class="mono">{d.config.dir}</span>{/if}</dd>
        <dt>Zuletzt übertragen</dt>
        <dd>{#if d.state.ok}{date(d.state.ok, true)} · {bytes(d.state.size)}{:else}noch nie{/if}</dd>
        <dt>Aufbewahrung</dt>
        <dd>die letzten {d.config.keep} Sicherungen</dd>
        {#if d.fingerprint}<dt>Server bestätigt</dt><dd class="mono">{d.fingerprint}</dd>{/if}
        {#if d.config.auth === 'key' && d.public_key}
          <dt>SSH-Schlüssel</dt>
          <dd><div class="mono small">{d.public_key}</div><div class="row wrap"><button class="btn sm" onclick={copyKey}><Icon name="copy" size={14} /> Kopieren</button><span class="small muted">Beim Zielserver in <code>authorized_keys</code> eintragen, dann „Verbindung prüfen“.</span></div></dd>
        {/if}
      </dl>
      <div class="row wrap">
        <button class="btn primary" onclick={runNow} disabled={!!busy || d.running}><Icon name="upload" size={15} /> {d.running ? 'Überträgt …' : 'Jetzt sichern'}</button>
        <button class="btn" onclick={test} disabled={!!busy || d.running}><Icon name="refresh" size={15} /> {busy === 'test' ? 'Prüfe …' : 'Verbindung prüfen'}</button>
        <button class="btn" onclick={edit}><Icon name="edit" size={15} /> Bearbeiten</button>
        <span class="grow"></span>
        <button class="btn ghost" onclick={files ? () => (files = null) : loadFiles} disabled={busy === 'files'}><Icon name={files ? 'chevron-down' : 'chevron'} size={15} /> {busy === 'files' ? 'Lade …' : 'Dateien am Ziel'}</button>
        <button class="btn icon ghost danger" title="Externe Sicherung entfernen" aria-label="Externe Sicherung entfernen" onclick={remove}><Icon name="trash" size={16} /></button>
      </div>
    </div>
    {#if files}
      <div class="table-wrap top">
        <table class="table">
          <thead><tr><th>Datei</th><th>Zeitpunkt</th><th class="right">Größe</th><th></th></tr></thead>
          <tbody>
            {#each files as x (x.name)}
              <tr>
                <td class="mono small">{x.name}</td>
                <td class="small nowrap">{date(x.time, true)}</td>
                <td class="right small nowrap">{bytes(x.size)}</td>
                <td class="right"><button class="btn sm icon ghost" title="Herunterladen" aria-label="Herunterladen" onclick={() => (dl = { name: x.name, creds: noCreds() })}><Icon name="download" size={15} /></button></td>
              </tr>
            {:else}
              <tr><td colspan="4" class="empty small">Noch keine Sicherung am Ziel.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/if}
</div>

<Modal bind:open title={d?.configured ? 'Externes Ziel bearbeiten' : 'Externes Ziel einrichten'} width={620}>
  {#if c}
    <div class="stack">
      <div class="field">
        <span class="label">Art des Ziels</span>
        <div class="segmented">
          <button type="button" class:active={c.type === 'webdav'} onclick={() => (c.type = 'webdav')}>WebDAV (Nextcloud, NAS)</button>
          <button type="button" class:active={c.type === 'sftp'} onclick={() => (c.type = 'sftp')}>SFTP (SSH)</button>
        </div>
      </div>
      {#if c.type === 'webdav'}
        <div class="field">
          <label for="rb-u">Adresse <Info title="WebDAV-Adresse" text="Bei Nextcloud unter Dateien → Einstellungen (unten links): https://cloud.example.org/remote.php/dav/files/NAME. http:// geht nur zu Adressen im eigenen Netz." /></label>
          <input id="rb-u" class="input mono" bind:value={c.url} placeholder="https://cloud.example.org/remote.php/dav/files/name" autocomplete="off" spellcheck="false" />
        </div>
      {:else}
        <div class="grid hostport">
          <div class="field"><label for="rb-h">Server</label><input id="rb-h" class="input mono" bind:value={c.host} placeholder="nas.example.org" autocomplete="off" spellcheck="false" /></div>
          <div class="field"><label for="rb-p">Port</label><input id="rb-p" class="input" inputmode="numeric" bind:value={c.port} /></div>
        </div>
        <div class="field">
          <span class="label">Anmeldung mit</span>
          <div class="segmented">
            <button type="button" class:active={c.auth === 'password'} onclick={() => (c.auth = 'password')}>Passwort</button>
            <button type="button" class:active={c.auth === 'key'} onclick={() => (c.auth = 'key')}>SSH-Schlüssel</button>
          </div>
          {#if c.auth === 'key'}<span class="help">Das Panel erzeugt einen eigenen Schlüssel. Den öffentlichen Teil zeigt es nach dem Speichern an.</span>{/if}
        </div>
      {/if}
      <div class="grid cols-2">
        <div class="field"><label for="rb-n">Benutzername</label><input id="rb-n" class="input" bind:value={c.user} autocomplete="off" /></div>
        {#if c.type === 'webdav' || c.auth === 'password'}
          <div class="field"><label for="rb-w">Passwort {#if c.type === 'webdav'}<Info title="Passwort" text="Bei Nextcloud am besten ein App-Passwort (Einstellungen → Sicherheit). Liegt nur in secrets.env auf dem Server." />{/if}</label><input id="rb-w" type="password" class="input" bind:value={sec.password} autocomplete="new-password" placeholder={d.password_set ? 'hinterlegt – leer = unverändert' : ''} /></div>
        {/if}
        <div class="field"><label for="rb-d">Ordner <span class="muted">(optional)</span></label><input id="rb-d" class="input mono" bind:value={c.dir} placeholder="vpn-backup" autocomplete="off" /></div>
        <div class="field"><label for="rb-k">Aufbewahren</label><div class="input-group"><input id="rb-k" class="input" inputmode="numeric" bind:value={c.keep} /><span class="suffix">Sicherungen</span></div></div>
      </div>
      <Switch bind:checked={c.enabled}>Täglich automatisch sichern</Switch>
      <div class="divider"></div>
      <div class="grid cols-2">
        <div class="field"><label for="rb-e">Passwort der Sicherung <Info title="Passwort der Sicherung" text="Damit werden die Dateien verschlüsselt. Bewahre es getrennt vom Server auf – ohne dieses Passwort lässt sich keine Sicherung mehr öffnen. Ein neues Passwort gilt nur für neue Dateien." /></label><input id="rb-e" type="password" class="input" bind:value={sec.encrypt} autocomplete="new-password" placeholder={d.encrypt_set ? 'hinterlegt – leer = unverändert' : `mind. ${minPassword} Zeichen`} /></div>
        {#if sec.encrypt || !d.encrypt_set}<div class="field"><label for="rb-e2">Wiederholen</label><input id="rb-e2" type="password" class="input" bind:value={sec.again} autocomplete="new-password" /></div>{/if}
      </div>
      {#if sec.again && sec.again !== sec.encrypt}<div class="small bad-text">Die Passwörter stimmen nicht überein.</div>{/if}
      <div class="divider"></div>
      <Confirmed bind:creds id="rb" />
    </div>
  {/if}
  {#snippet footer()}
    <button class="btn" onclick={() => (open = false)}>Abbrechen</button>
    <button class="btn primary" onclick={save} disabled={!!busy || !okForm}>{busy === 'save' ? 'Speichere …' : 'Speichern'}</button>
  {/snippet}
</Modal>

<Modal open={!!host} onclose={() => (host = '')} title="Ist das dein Server?" width={520}>
  <div class="stack">
    <p class="flat">Das Panel verbindet sich zum ersten Mal mit diesem Server. Vergleiche den Fingerabdruck, bevor Zugangsdaten übertragen werden:</p>
    <pre class="code">{host}</pre>
    <p class="flat small muted">Auf dem Zielserver zeigt ihn <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> (je nach Server auch <code>ecdsa</code> oder <code>rsa</code>).</p>
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (host = '')}>Abbrechen</button>
    <button class="btn primary" onclick={trust}>Stimmt überein</button>
  {/snippet}
</Modal>

<Modal open={!!dl.name} onclose={() => (dl.name = '')} title="Sicherung herunterladen" subtitle={dl.name} width={480}>
  <Confirmed bind:creds={dl.creds} id="rbd" />
  {#snippet footer()}
    <button class="btn" onclick={() => (dl.name = '')}>Abbrechen</button>
    <button class="btn primary" onclick={download} disabled={!!busy || !ready(dl.creds)}><Icon name="download" size={15} /> {busy === 'download' ? 'Lade …' : 'Herunterladen'}</button>
  {/snippet}
</Modal>

<style>
  .top {
    border-top: 1px solid var(--border);
  }
  .hostport {
    grid-template-columns: minmax(0, 3fr) minmax(0, 1fr);
  }
  .flat {
    margin: 0;
  }
</style>
