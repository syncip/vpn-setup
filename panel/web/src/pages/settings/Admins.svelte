<script>
  // Einstellungen → Administratoren
  import SettingsCard from '../../components/SettingsCard.svelte';
  import Modal from '../../components/Modal.svelte';
  import Icon from '../../components/Icon.svelte';
  import { confirmDialog } from '../../components/Confirm.svelte';
  import { get, post, del, run } from '../../lib/api.js';
  import { date } from '../../lib/format.js';
  import { session } from '../../lib/state.svelte.js';

  let admins = $state([]);
  let open = $state(false);
  let na = $state({ username: '', password: '' });
  async function load() {
    admins = await get('/admins');
  }
  load();
  export function add() {
    na = { username: '', password: '' };
    open = true;
  }
  async function create() {
    if (await run(() => post('/admins', na), 'Administrator angelegt')) {
      open = false;
      load();
    }
  }
  async function remove(a) {
    if (!(await confirmDialog({ title: `${a.username} löschen?`, text: 'Der Zugang zum Panel wird entfernt.', ok: 'Löschen', danger: true }))) return;
    if (await run(() => del(`/admins/${a.id}`), 'Administrator gelöscht')) load();
  }
</script>

<SettingsCard title="Administratoren" desc="Jeder hat vollen Zugriff. Passwort und Zwei-Faktor-Anmeldung stellt jeder unter „Mein Konto“ selbst ein." setting="admins">
  {#snippet info()}
    <p><b>Passwort vergessen?</b> Auf dem Server als root:</p>
    <pre>vpn admin passwd &lt;name&gt;
vpn admin 2fa-off &lt;name&gt;</pre>
  {/snippet}
  <div class="table-wrap">
    <table class="table">
      <thead><tr><th>Name</th><th>Zwei-Faktor-Anmeldung</th><th>Angelegt</th><th></th></tr></thead>
      <tbody>
        {#each admins as a (a.id)}
          <tr>
            <td class="strong">{a.username} {#if a.id === session.user.id}<span class="badge accent">du</span>{/if}</td>
            <td>{#if a.totp_enabled}<span class="badge ok">an</span>{:else}<span class="badge warn">aus</span>{/if}</td>
            <td class="small muted">{date(a.created)}</td>
            <td class="right">{#if a.id !== session.user.id}<button class="btn sm icon ghost danger" title="Löschen" aria-label="Löschen" onclick={() => remove(a)}><Icon name="trash" size={15} /></button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</SettingsCard>

<Modal bind:open title="Administrator anlegen" width={460}>
  <div class="stack">
    <div class="field"><label for="na-u">Benutzername</label><input id="na-u" class="input" bind:value={na.username} autocomplete="off" /></div>
    <div class="field"><label for="na-p">Passwort</label><input id="na-p" type="password" class="input" bind:value={na.password} autocomplete="new-password" placeholder="mindestens 10 Zeichen" /></div>
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (open = false)}>Abbrechen</button>
    <button class="btn primary" onclick={create} disabled={!na.username || !na.password}>Anlegen</button>
  {/snippet}
</Modal>
