<script>
  // System → Sicherung: herunterladen, einspielen, automatisch an ein externes Ziel und Wiederherstellungspunkte
  import PageHead from '../components/PageHead.svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import Switch from '../components/Switch.svelte';
  import RestorePoints from '../components/RestorePoints.svelte';
  import RemoteBackup from '../components/RemoteBackup.svelte';
  import Confirmed, { ready, noCreds } from '../components/Confirmed.svelte';
  import { confirmDialog } from '../components/Confirm.svelte';
  import { get, del, run, postFile, upload } from '../lib/api.js';
  import { date } from '../lib/format.js';
  import { toast } from '../lib/state.svelte.js';

  let bk = $state(null);
  async function load() {
    bk = await get('/backup');
  }
  load();

  // ---------- Herunterladen ----------
  let ex = $state({ open: false, password: '', again: '', logs: false, creds: noCreds() });
  let busy = $state('');
  const min = $derived(bk?.min_password || 12);
  const exOk = $derived(ex.password.length >= min && ex.password === ex.again && ready(ex.creds));
  function openExport() {
    ex = { open: true, password: '', again: '', logs: ex.logs, creds: noCreds() };
  }
  async function exportBackup() {
    busy = 'export';
    const r = await run(() => postFile('/backup/export', { password: ex.password, ...ex.creds, logs: ex.logs }, 'vpnpanel.vpnbak'));
    busy = '';
    if (r) {
      ex.open = false;
      toast(`Sicherung gespeichert: ${r.name}`);
    }
  }

  // ---------- Einspielen ----------
  let rs = $state({ open: false, file: null, password: '', creds: noCreds() });
  let restarting = $state(false);
  async function restoreBackup() {
    if (!(await confirmDialog({ title: 'Sicherung einspielen?', text: 'Alle Nutzer, Server, Einstellungen und Zugangsdaten werden durch den Stand der Sicherung ersetzt. Das Panel startet dafür neu; die bisherigen Dateien bleiben auf dem Server in einem Ordner „restore-bak-…“ erhalten.', ok: 'Einspielen und neu starten', danger: true }))) return;
    const f = new FormData();
    f.append('password', rs.password);
    f.append('current', rs.creds.current);
    f.append('code', rs.creds.code);
    f.append('file', rs.file);
    busy = 'restore';
    const r = await run(() => upload('/backup/restore', f));
    busy = '';
    if (!r) return;
    rs = { open: false, file: null, password: '', creds: noCreds() };
    if (r.restart) waitRestart();
    else {
      toast('Sicherung abgelegt – wird beim nächsten Start des Dienstes eingespielt');
      load();
    }
  }
  // nach dem Neustart neu laden (die Anmeldung stammt dann aus der Sicherung)
  async function waitRestart() {
    restarting = true;
    await new Promise((r) => setTimeout(r, 4000));
    for (let i = 0; i < 60; i++) {
      try {
        const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
        if (res.status === 200 || res.status === 401) return location.reload();
      } catch {
        /* startet noch */
      }
      await new Promise((r) => setTimeout(r, 2000));
    }
    restarting = false;
    toast('Das Panel ist nicht zurückgekommen – auf dem Server „systemctl status vpnpanel“ prüfen', 'error');
  }
  async function cancelRestore() {
    if (await run(() => del('/backup/restore'), 'Abgelegte Sicherung verworfen')) load();
  }
</script>

<PageHead subtitle="Den ganzen Stand des Panels herunterladen, auslagern und wiederherstellen" helpTitle="Sicherung" helpWide>
  {#snippet help()}
    <p>Eine Sicherung enthält Datenbank (Nutzer, Server, Schlüssel, Einstellungen, Statistik), <code>secrets.env</code> und die Zertifikate – verschlüsselt mit einem Passwort deiner Wahl (AES-256, scrypt). Ohne dieses Passwort lässt sie sich nicht öffnen.</p>
    <p><b>Auf dem Server</b> geht das auch per Kommandozeile:</p>
    <pre>VPNPANEL_BACKUP_PASSWORD='…' vpn backup create /root/panel.vpnbak
vpn backup restore /root/panel.vpnbak
systemctl restart vpnpanel</pre>
    <p>Ohne Umgebungsvariable fragt <code>vpn backup</code> das Passwort ab. Mit <code>--ohne-protokolle</code> bleiben DNS- und Anmeldeprotokoll draußen.</p>
  {/snippet}
  <button class="btn" onclick={() => (rs = { open: true, file: null, password: '', creds: noCreds() })} disabled={!bk || restarting} data-setting="backup_restore"><Icon name="upload" size={16} /> Sicherung einspielen</button>
  <button class="btn primary" onclick={openExport} disabled={!bk || restarting} data-setting="backup_export"><Icon name="download" size={16} /> Sicherung herunterladen</button>
</PageHead>

<div class="stack">
  {#if restarting}
    <div class="notice"><Icon name="refresh" /><div>Das Panel startet neu und spielt die Sicherung ein. Die Seite lädt danach von selbst neu – melde dich dann mit den Zugangsdaten aus der Sicherung an.</div></div>
  {:else if bk?.pending}
    <div class="notice warn">
      <Icon name="alert" />
      <div class="grow">Eine Sicherung vom {date(bk.pending.created, true)} (Version {bk.pending.version}, {bk.pending.files} Dateien) liegt bereit und wird beim nächsten Start des Dienstes eingespielt.</div>
      <button class="btn sm" onclick={cancelRestore}>Verwerfen</button>
    </div>
  {/if}
  <RemoteBackup minPassword={min} />
  <RestorePoints onrestart={waitRestart} />
</div>

<Modal bind:open={ex.open} title="Sicherung herunterladen" subtitle="Eine verschlüsselte Datei (.vpnbak) mit dem ganzen Stand des Panels" width={520}>
  <div class="stack">
    <div class="grid cols-2">
      <div class="field"><label for="b-p">Passwort der Sicherung</label><input id="b-p" type="password" class="input" bind:value={ex.password} autocomplete="new-password" placeholder="mind. {min} Zeichen" /></div>
      <div class="field"><label for="b-a">Wiederholen</label><input id="b-a" type="password" class="input" bind:value={ex.again} autocomplete="new-password" /></div>
    </div>
    {#if ex.again && ex.again !== ex.password}<div class="small bad-text">Die Passwörter stimmen nicht überein.</div>{/if}
    <div class="notice small"><Icon name="key" size={16} /><span>Gut aufbewahren: Ohne dieses Passwort lässt sich die Datei nie wieder öffnen.</span></div>
    <Switch bind:checked={ex.logs}>DNS- und Anmeldeprotokoll mitsichern (größer)</Switch>
    <div class="divider"></div>
    <Confirmed bind:creds={ex.creds} id="b" />
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (ex.open = false)}>Abbrechen</button>
    <button class="btn primary" onclick={exportBackup} disabled={!!busy || !exOk}><Icon name="download" size={15} /> {busy === 'export' ? 'Erstelle …' : 'Herunterladen'}</button>
  {/snippet}
</Modal>

<Modal bind:open={rs.open} title="Sicherung einspielen" subtitle="Ersetzt den kompletten Stand des Panels" width={520}>
  <div class="stack">
    <div class="notice warn small"><Icon name="alert" size={16} /><span>Die Datei wird zuerst geprüft (Passwort, Prüfsummen, Version); erst dann startet das Panel neu und spielt sie ein. Die bisherigen Dateien bleiben auf dem Server in <code>restore-bak-…</code>.{#if bk && !bk.restart}&nbsp;Ohne Dienstverwaltung wird sie erst beim nächsten Start eingespielt.{/if}</span></div>
    <div class="field"><label for="r-f">Datei (.vpnbak)</label><input id="r-f" type="file" class="input" accept=".vpnbak" onchange={(e) => (rs.file = e.currentTarget.files[0] || null)} /></div>
    <div class="field"><label for="r-p">Passwort der Sicherung</label><input id="r-p" type="password" class="input" bind:value={rs.password} autocomplete="off" /></div>
    <div class="divider"></div>
    <Confirmed bind:creds={rs.creds} id="r" />
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (rs.open = false)}>Abbrechen</button>
    <button class="btn danger solid" onclick={restoreBackup} disabled={!!busy || !rs.file || !rs.password || !ready(rs.creds)}><Icon name="upload" size={15} /> {busy === 'restore' ? 'Prüfe …' : 'Prüfen und einspielen'}</button>
  {/snippet}
</Modal>
