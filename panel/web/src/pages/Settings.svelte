<script>
  // Einstellungen: je Unterpunkt eine Seite aus pages/settings/. Aufbau überall gleich: <SettingsCard> mit Zeilen
  // aus <Setting>, gespeichert über die eine <SaveBar> unten. Verzeichnis aller Einstellungen: lib/settings.js.
  import PageHead from '../components/PageHead.svelte';
  import AlarmsPanel from '../components/AlarmsPanel.svelte';
  import Icon from '../components/Icon.svelte';
  import All from './settings/All.svelte';
  import General from './settings/General.svelte';
  import Security from './settings/Security.svelte';
  import DNSSettings from './settings/DNSSettings.svelte';
  import Notify from './settings/Notify.svelte';
  import Admins from './settings/Admins.svelte';
  import Account from './settings/Account.svelte';
  import { go } from '../lib/state.svelte.js';

  let { tab = 'all' } = $props();
  const PAGES = {
    all: [All, 'Jede Einstellung des Panels mit ihrem aktuellen Wert – ein Klick führt direkt zum Feld'],
    general: [General, 'Adressen, Abo, Anmeldung und Statistik'],
    security: [Security, 'Was VPN-Nutzer erreichen dürfen und wer sich am Panel anmelden kann'],
    dns: [DNSSettings, 'Auflösung, Verteilung und Zwischenspeicher des Panel-DNS'],
    notify: [Notify, 'Mailserver, Anlässe und Empfänger der Benachrichtigungen'],
    alarms: [AlarmsPanel, 'Eigene Regeln, die jede Minute geprüft werden'],
    admins: [Admins, 'Wer sich am Panel anmelden darf'],
    account: [Account, 'Deine Anmeldung: Name, E-Mail, Passwort, Zwei-Faktor-Anmeldung und Sitzungen'],
  };
  $effect(() => {
    if (!PAGES[tab]) go('/settings', true);
  });
  const page = $derived(PAGES[tab] || PAGES.all);
  const Body = $derived(page[0]);
  let body = $state();
</script>

<PageHead subtitle={page[1]}>
  {#if tab === 'alarms'}<button class="btn primary" onclick={() => body?.add()}><Icon name="plus" size={16} /> Alarm anlegen</button>{/if}
  {#if tab === 'admins'}<button class="btn primary" onclick={() => body?.add()}><Icon name="plus" size={16} /> Administrator anlegen</button>{/if}
</PageHead>

<div class:narrow={tab !== 'all' && tab !== 'alarms' && tab !== 'account'}>
  {#key tab}<Body bind:this={body} />{/key}
</div>
