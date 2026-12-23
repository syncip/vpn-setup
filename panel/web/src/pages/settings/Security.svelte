<script>
  // Einstellungen → Sicherheit: lokale Netze, Login-Sperre, gesperrte Adressen
  import SettingsCard from '../../components/SettingsCard.svelte';
  import Setting from '../../components/Setting.svelte';
  import SaveBar from '../../components/SaveBar.svelte';
  import Switch from '../../components/Switch.svelte';
  import Loading from '../../components/Loading.svelte';
  import Icon from '../../components/Icon.svelte';
  import { confirmDialog } from '../../components/Confirm.svelte';
  import { get, post, put, run } from '../../lib/api.js';
  import { date } from '../../lib/format.js';
  import { form } from '../../lib/form.svelte.js';

  const KEYS = ['private_block', 'private_allow', 'login_max_fails', 'login_window', 'login_lock', 'login_lock_grow', 'login_allow'];
  const f = form();
  const pick = (all) => Object.fromEntries(KEYS.map((k) => [k, all[k] ?? '']));
  let wasBlocked = $state(true);
  function loaded(r) {
    f.load(pick(r));
    wasBlocked = r.private_block !== '0';
  }
  get('/settings').then(loaded);
  async function save() {
    if (wasBlocked && f.v.private_block === '0' && !(await confirmDialog({ title: 'Lokale Netze freigeben?', text: 'VPN-Nutzer können dann das interne Netz des Servers erreichen – auch den Proxmox-Host und dessen Weboberfläche.', ok: 'Freigeben', danger: true }))) return;
    const r = await run(() => put('/settings', f.data()), 'Einstellungen gespeichert');
    if (r) loaded(r);
  }

  // ---------- gesperrte Adressen ----------
  let locks = $state(null);
  let lock = $state({ net: '', minutes: '1440', reason: '' });
  let showOld = $state(false);
  async function loadLocks() {
    locks = await get('/security/locks');
  }
  loadLocks();
  async function addLock() {
    if (await run(() => post('/security/locks', { net: lock.net.trim(), minutes: Number(lock.minutes) || 0, reason: lock.reason }), 'Adresse gesperrt')) {
      lock = { net: '', minutes: '1440', reason: '' };
      loadLocks();
    }
  }
  async function unlock(net) {
    if (await run(() => post('/security/locks/remove', { net }), `${net} entsperrt`)) loadLocks();
  }
  const until = (l) => (l.until ? (l.active ? `bis ${date(l.until, true)}` : `abgelaufen ${date(l.until, true)}`) : 'dauerhaft');
  const active = $derived(locks?.locks.filter((l) => l.active).length || 0);
</script>

{#if !f.v}
  <Loading />
{:else}
  <div class="stack">
    <SettingsCard title="Lokale Netze für VPN-Nutzer" desc="Schützt das interne Netz, den Proxmox-Host und den Server selbst">
      {#snippet info()}
        <p>Ohne Sperre könnten VPN-Nutzer über den Server private Adressen erreichen – das interne Netz des Containers (z. B. 10.10.10.0/24 mit dem Proxmox-Host und seiner Weboberfläche), andere VMs, Loopback-Dienste (Panel, Xray-API) und die öffentliche Adresse des Servers selbst.</p>
        <ul>
          <li>Gesperrt: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT/Tailscale), 127.0.0.0/8, 169.254.0.0/16, IPv6 fc00::/7, fe80::/10, ::1 – und die Adressen der Server-Domain.</li>
          <li>Gilt für WireGuard, OpenVPN, VLESS, Hysteria2 und Proxy.</li>
          <li>Netze zwischen VPN-Servern gibst du gezielt unter <a href="#/servers/access">Server → Zugriff zwischen Netzen</a> frei. Geräte desselben WireGuard-Servers erreichen sich weiter nach dessen Einstellung.</li>
          <li>Ausnahmen gelten für alle VPN-Nutzer.</li>
        </ul>
      {/snippet}
      <Setting id="private_block" label="Lokale Netze sperren" help="Empfohlen." inline>
        <Switch label="Lokale Netze sperren" checked={f.v.private_block !== '0'} onchange={(on) => (f.v.private_block = on ? '1' : '0')} />
      </Setting>
      <Setting id="private_allow" for="priv-allow" label="Ausnahmen für alle" help="Trotzdem erreichbar. Eine Adresse oder ein Netz je Zeile.">
        <textarea id="priv-allow" class="input mono" rows="3" bind:value={f.v.private_allow} disabled={f.v.private_block === '0'} placeholder="192.168.50.0/24"></textarea>
      </Setting>
    </SettingsCard>

    <SettingsCard title="Login-Sperre" desc="Sperrt Adressen nach zu vielen fehlgeschlagenen Anmeldungen am Panel">
      {#snippet info()}
        <p>Gesperrt wird die <b>Adresse</b>, von der die Versuche kamen – nie der Benutzername. So kann niemand, der deinen Namen kennt, dich aussperren: Von einer anderen Adresse kommst du immer rein.</p>
        <ul>
          <li>IPv4 zählt je Adresse, IPv6 je /64-Netz (ein Anschluss hat dort beliebig viele Adressen).</li>
          <li>Falsche 2FA-Codes zählen als Fehlversuch.</li>
          <li>Jede Sperre steht unter <a href="#/system/events">System → Ereignisse</a> und kommt – falls eingerichtet – per E-Mail.</li>
        </ul>
      {/snippet}
      <Setting id="login_max_fails" label="Sperren nach" help="Fehlversuche innerhalb des Zeitraums.">
        <div class="grid cols-2">
          <div class="input-group"><input class="input" inputmode="numeric" aria-label="Fehlversuche" bind:value={f.v.login_max_fails} /><span class="suffix">Versuchen</span></div>
          <div class="input-group"><input class="input" inputmode="numeric" aria-label="Zeitraum in Minuten" bind:value={f.v.login_window} /><span class="suffix">Minuten</span></div>
        </div>
      </Setting>
      <Setting for="ll-l" label="Dauer der Sperre">
        <div class="input-group"><input id="ll-l" class="input" inputmode="numeric" bind:value={f.v.login_lock} /><span class="suffix">Minuten</span></div>
      </Setting>
      <Setting label="Dauer bei Wiederholung verdoppeln" help="Innerhalb eines Tages, höchstens 24 Stunden." inline>
        <Switch label="Dauer bei Wiederholung verdoppeln" checked={f.v.login_lock_grow !== '0'} onchange={(on) => (f.v.login_lock_grow = on ? '1' : '0')} />
      </Setting>
      <Setting id="login_allow" for="ll-a" label="Nie sperren" help="Eine Adresse oder ein Netz je Zeile, z. B. dein Zuhause.{locks?.you ? ` Deine Adresse gerade: ${locks.you}` : ''}" info="Zum Beispiel dein Zuhause mit fester Adresse oder das Tailscale-Netz 100.64.0.0/10. Von hier aus wird nie gesperrt – Fehlversuche stehen trotzdem im Anmeldeprotokoll.">
        <textarea id="ll-a" class="input mono" rows="3" bind:value={f.v.login_allow} placeholder={'203.0.113.7\n100.64.0.0/10'}></textarea>
      </Setting>
    </SettingsCard>

    <SettingsCard title="Gesperrte Adressen" desc="Sperren und Entsperren wirkt sofort" setting="login_locks">
      {#snippet badge()}{#if locks}<span class="badge {active ? 'warn' : 'muted'}">{active} aktiv</span>{/if}{/snippet}
      <Setting for="lk-n" label="Adresse von Hand sperren">
        <input id="lk-n" class="input mono" placeholder="IP-Adresse oder Netz" bind:value={lock.net} onkeydown={(e) => e.key === 'Enter' && lock.net.trim() && addLock()} />
        <input class="input" aria-label="Grund" placeholder="Grund (optional)" bind:value={lock.reason} maxlength="120" />
        <div class="row">
          <select class="input grow" aria-label="Dauer" bind:value={lock.minutes}>
            <option value="60">1 Stunde</option>
            <option value="1440">1 Tag</option>
            <option value="10080">7 Tage</option>
            <option value="43200">30 Tage</option>
            <option value="0">dauerhaft</option>
          </select>
          <button class="btn" onclick={addLock} disabled={!lock.net.trim()}><Icon name="lock" size={15} /> Sperren</button>
        </div>
      </Setting>
      {#if locks}
        {@const shown = locks.locks.filter((l) => l.active || showOld)}
        <div class="table-wrap top">
          <table class="table">
            <tbody>
              {#each shown as l (l.net)}
                <tr class:muted={!l.active}>
                  <td><span class="mono small">{l.net}</span>{#if l.manual}&nbsp;<span class="badge">von Hand</span>{/if}<div class="tiny muted">{l.reason}</div></td>
                  <td class="small nowrap">{until(l)}</td>
                  <td class="right"><button class="btn sm" onclick={() => unlock(l.net)}>{l.active ? 'Entsperren' : 'Entfernen'}</button></td>
                </tr>
              {:else}
                <tr><td class="empty small">Keine Adresse gesperrt.</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
        {#if locks.locks.some((l) => !l.active)}
          <Setting label="Abgelaufene Sperren zeigen" help="Der letzten 24 Stunden." inline><Switch label="Abgelaufene Sperren zeigen" bind:checked={showOld} /></Setting>
        {/if}
      {/if}
    </SettingsCard>
    <SaveBar form={f} onsave={save} />
  </div>
{/if}

<style>
  .top {
    border-top: 1px solid var(--border);
  }
</style>
