<script>
  // Einstellungen → E-Mail: Mailserver, Anlässe, Empfänger
  import SettingsCard from '../../components/SettingsCard.svelte';
  import Setting from '../../components/Setting.svelte';
  import SaveBar from '../../components/SaveBar.svelte';
  import Switch from '../../components/Switch.svelte';
  import Loading from '../../components/Loading.svelte';
  import Icon from '../../components/Icon.svelte';
  import { confirmDialog } from '../../components/Confirm.svelte';
  import { get, post, put, del, run } from '../../lib/api.js';
  import { form } from '../../lib/form.svelte.js';
  import { session, toast } from '../../lib/state.svelte.js';

  const KEYS = ['mail_enabled', 'smtp_host', 'smtp_port', 'smtp_security', 'smtp_user', 'mail_from', 'notify_events'];
  const f = form();
  let n = $state(null);
  let pw = $state('');
  let editPw = $state(false);
  async function load() {
    const [all, r] = await Promise.all([get('/settings'), get('/notify')]);
    f.load(Object.fromEntries(KEYS.map((k) => [k, all[k] ?? ''])));
    n = r;
    pw = '';
    editPw = !r.password_set;
  }
  load();
  const evOn = (k) => f.v.notify_events.split(',').includes(k);
  function toggleEv(k, on) {
    const set = new Set(f.v.notify_events.split(',').filter(Boolean));
    if (on) set.add(k);
    else set.delete(k);
    // immer in der Reihenfolge der Liste speichern
    f.v.notify_events = [...set].sort((a, b) => order(a) - order(b)).join(',');
  }
  const order = (k) => n.events.findIndex((e) => e.key === k);
  function setSecurity(v) {
    const m = f.v;
    m.smtp_security = v;
    if (v === 'tls' && (m.smtp_port === '587' || m.smtp_port === '25')) m.smtp_port = '465';
    if (v === 'starttls' && (m.smtp_port === '465' || m.smtp_port === '25')) m.smtp_port = '587';
    if (v === 'none' && (m.smtp_port === '465' || m.smtp_port === '587')) m.smtp_port = '25';
  }
  async function save() {
    if (pw && !(await run(() => put('/notify/password', { password: pw })))) return;
    if (await run(() => put('/settings', f.data()), 'Einstellungen gespeichert')) load();
  }
  function reset() {
    f.reset();
    pw = '';
    editPw = !n.password_set;
  }
  async function removePw() {
    if (!(await confirmDialog({ title: 'Passwort entfernen?', text: 'Das Passwort des Mailservers wird aus secrets.env gelöscht.', ok: 'Entfernen', danger: true }))) return;
    if (await run(() => del('/notify/password'), 'Passwort entfernt')) n = await get('/notify').then((r) => ((editPw = true), r));
  }
  let testing = $state(false);
  async function test() {
    testing = true;
    const r = await run(() => post('/notify/test'));
    testing = false;
    if (r) {
      // Antwort des Mailservers (mit Queue-ID): ab hier ist die Mail beim Mailserver – kommt sie nicht an,
      // liegt es an Spamfilter oder Zustellung (Spam-Ordner, Protokoll des Mailanbieters)
      toast(`Testmail an ${r.to} vom Mailserver angenommen${r.reply ? ` (${r.reply})` : ''} – nicht angekommen? Spam-Ordner prüfen`);
      n = await get('/notify');
    }
  }
</script>

{#if !f.v || !n}
  <Loading />
{:else}
  <div class="stack">
    <SettingsCard title="E-Mail-Versand" desc="Über welches Postfach das Panel Nachrichten verschickt">
      <Setting id="mail_enabled" label="Benachrichtigungen verschicken" help="Aus = Hinweise erscheinen nur im Panel." inline>
        <Switch label="Benachrichtigungen verschicken" checked={f.v.mail_enabled === '1'} onchange={(on) => (f.v.mail_enabled = on ? '1' : '0')} />
      </Setting>
      <Setting id="smtp_host" for="m-h" label="Mailserver (SMTP)">
        <input id="m-h" class="input" bind:value={f.v.smtp_host} placeholder="smtp.example.org" autocomplete="off" />
      </Setting>
      <Setting label="Verschlüsselung und Port" info="STARTTLS (meist Port 587) oder TLS (Port 465) – beides verschlüsselt. „Ohne“ nur für einen Mailserver im eigenen Netz ohne Anmeldung; ein Passwort wird nie unverschlüsselt gesendet.">
        <div class="row">
          <div class="segmented">
            {#each [['starttls', 'STARTTLS'], ['tls', 'TLS'], ['none', 'Ohne']] as [k, l]}
              <button class:active={f.v.smtp_security === k} onclick={() => setSecurity(k)}>{l}</button>
            {/each}
          </div>
          <input class="input grow" aria-label="Port" inputmode="numeric" bind:value={f.v.smtp_port} />
        </div>
      </Setting>
      <Setting for="m-u" label="Benutzername" help="Leer = ohne Anmeldung."><input id="m-u" class="input" bind:value={f.v.smtp_user} autocomplete="off" /></Setting>
      <Setting for="m-pw" label="Passwort" info="Liegt nur in /etc/vpn/secrets.env auf dem Server (Rechte 600), nie in der Datenbank. Das Panel zeigt es nie wieder an.">
        {#if editPw}
          <div class="row">
            <input id="m-pw" type="password" class="input grow" bind:value={pw} autocomplete="new-password" placeholder={n.password_set ? 'neues Passwort' : 'Passwort des Postfachs'} />
            {#if n.password_set}<button class="btn ghost" onclick={() => ((editPw = false), (pw = ''))}>Abbrechen</button>{/if}
          </div>
        {:else}
          <div class="row"><span class="badge ok">hinterlegt</span><span class="grow"></span><button class="btn sm" onclick={() => (editPw = true)}>Ersetzen</button><button class="btn sm ghost danger" onclick={removePw}>Entfernen</button></div>
        {/if}
      </Setting>
      <Setting id="mail_from" for="m-f" label="Absender"><input id="m-f" class="input" bind:value={f.v.mail_from} placeholder="VPN-Panel <panel@example.org>" autocomplete="off" /></Setting>
      <Setting label="Verbindung testen" help={session.user.email ? `Geht an ${session.user.email}. Änderungen vorher speichern.` : 'Dafür in „Mein Konto“ eine E-Mail-Adresse eintragen.'} inline>
        <button class="btn" onclick={test} disabled={testing || f.dirty || !!pw || !session.user.email}><Icon name="mail" size={15} /> {testing ? 'Sende …' : 'Testmail senden'}</button>
      </Setting>
    </SettingsCard>

    <SettingsCard title="Anlässe" desc="Wobei eine E-Mail kommt" setting="notify_events">
      {#snippet info()}<p>Ausfälle werden nach zwei Prüfungen in Folge gemeldet (ca. 2 Minuten), die Wiederkehr nur nach einer Ausfallmeldung. Gleiche Meldungen höchstens alle 30 Minuten.</p><p>Eigene Regeln, z. B. „CPU über 90 %“, legst du unter <a href="#/settings/alarms">Alarme</a> an.</p>{/snippet}
      {#each n.events as ev (ev.key)}
        <Setting label={ev.label} inline><Switch label={ev.label} checked={evOn(ev.key)} onchange={(on) => toggleEv(ev.key, on)} /></Setting>
      {/each}
    </SettingsCard>

    <SettingsCard title="Empfänger" desc="Alle Administratoren mit E-Mail-Adresse und eingeschalteten Benachrichtigungen">
      <div class="card-pad stack-sm">
        {#each n.recipients as r}
          <div class="row"><Icon name="mail" size={14} /> {r}</div>
        {:else}
          <div class="notice warn"><Icon name="alert" /><div>Noch kein Empfänger. Jeder Administrator trägt seine Adresse in <a href="#/settings/account">Mein Konto</a> ein und schaltet Benachrichtigungen ein.</div></div>
        {/each}
        {#if n.sent?.length}
          <div class="tiny muted">Testmodus – nicht wirklich verschickt:</div>
          <pre class="code tiny">{n.sent.slice(-12).join('\n')}</pre>
        {/if}
      </div>
    </SettingsCard>
    <SaveBar form={f} dirty={f.dirty || !!pw} onreset={reset} onsave={save} />
  </div>
{/if}
