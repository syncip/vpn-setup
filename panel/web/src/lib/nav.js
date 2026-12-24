// Menü des Panels: die einzige Stelle, an der Bereiche und Unterseiten stehen. Daraus entstehen Seitenleiste,
// Seitentitel (PageHead), Reiter auf dem Handy und die Seiten in der Schnellsuche.
//   subs: [Adresse, Bezeichnung, Symbol, Stichwörter für die Suche, weitere Adressen dieses Punkts]
//   keys: Schlüssel der Hinweise („Braucht Aufmerksamkeit“), die einen Punkt am Bereich zeigen
//   gap:  Abstand davor (Verwaltung getrennt vom VPN)
export const NAV = [
  { path: '/', label: 'Übersicht', icon: 'home', count: true, kw: 'start dashboard live traffic aufmerksamkeit' },
  {
    path: '/users',
    label: 'Nutzer',
    icon: 'users',
    subs: [
      ['/users', 'Alle Nutzer', 'users', 'benutzer konten kunden'],
      ['/users/plans', 'Tarife & Limits', 'tag', 'volumen drosselung limit tarif kontingent'],
    ],
  },
  {
    path: '/servers',
    label: 'Server',
    icon: 'server',
    subs: [
      ['/servers', 'Alle Server', 'server', 'wireguard vless hysteria openvpn protokolle'],
      ['/servers/wg', 'WireGuard-Netz', 'network', 'netzwerk geräte homelab matrix mesh'],
      ['/servers/access', 'Zugriff zwischen Netzen', 'lock', 'zugriff zwischen servern netze freigeben'],
    ],
  },
  {
    path: '/routing',
    label: 'Routing',
    icon: 'route',
    keys: ['exit:', 'exitlimit:', 'group:', 'grouplimit:'],
    subs: [
      ['/routing', 'Übersicht', 'activity', 'ausgang externes vpn proxy'],
      ['/routing/map', 'Karte', 'network', 'topologie live verkehr störungen netzwerk aufbau stufen', ['/routing/live']],
      ['/routing/exits', 'Ausgänge', 'globe', 'externes vpn anbieter wireguard openvpn tor hochladen speedtest'],
      ['/routing/groups', 'Gruppen', 'layers', 'ausgangsgruppen failover ausweich'],
      ['/routing/rules', 'Ziel-Regeln', 'route', 'routing domains länder regeln'],
      ['/routing/iplists', 'IP-Listen', 'filter', 'sperrliste freigabe länder ip'],
      ['/routing/proxy', 'Proxy-Server', 'server', 'socks5 http proxy fernseher'],
    ],
  },
  {
    path: '/dns',
    label: 'DNS',
    icon: 'globe',
    keys: ['unbound', 'cert:'],
    subs: [
      ['/dns', 'Übersicht', 'activity', 'statistik anfragen gesperrt'],
      ['/dns/log', 'Protokoll', 'list', 'log anfragen'],
      ['/dns/profiles', 'Filterprofile', 'shield', 'filter profil kinder werbung'],
      ['/dns/lists', 'Blocklisten', 'filter', 'werbeblocker tracker adblock'],
      ['/dns/smart', 'SmartDNS', 'route', 'streaming netflix disney ausgang gruppe region'],
      ['/dns/external', 'Ohne VPN', 'phone', 'doh dot verschlüsselt freigabe zertifikat von außen'],
    ],
  },
  {
    path: '/traffic',
    label: 'Verkehrsanalyse',
    icon: 'filter',
    subs: [
      ['/traffic', 'Übersicht', 'activity', 'dpi deep packet inspection datenfluss wohin wer anwendungen kategorien'],
      ['/traffic/devices', 'Geräte', 'phone', 'wer nutzer verbrauch je gerät'],
      ['/traffic/apps', 'Anwendungen', 'layers', 'apps dienste youtube netflix whatsapp protokolle'],
      ['/traffic/hosts', 'Ziele', 'globe', 'domains server länder wohin'],
      ['/traffic/live', 'Verbindungen', 'link', 'live verbindungen laufend jetzt'],
    ],
  },
  {
    path: '/stats',
    label: 'Statistik',
    icon: 'stats',
    subs: [
      ['/stats', 'Verkehr', 'stats', 'traffic verlauf grafik datenmenge'],
      ['/stats/live', 'Live', 'activity', 'geschwindigkeit verbunden geräte online'],
      ['/stats/servers', 'Server', 'server', 'verkehr je server vergleich'],
      ['/stats/exits', 'Ausgänge', 'route', 'ausgang verkehr live grafik'],
      ['/stats/dns', 'DNS', 'globe', 'anfragen live grafik'],
      ['/stats/smart', 'SmartDNS', 'route', 'streaming verkehr'],
    ],
  },
  {
    path: '/system',
    label: 'System',
    icon: 'activity',
    gap: true,
    keys: ['err:', 'port:', 'disk', 'mem', 'pkg:', 'backup'],
    subs: [
      ['/system', 'Zustand', 'activity', 'komponenten cpu ram anwenden einsammeln portweiterleitungen'],
      ['/system/effective', 'Was gilt?', 'search', 'wirksame einstellungen herkunft routing dns limits nutzer gerät'],
      ['/system/events', 'Ereignisse', 'clock', 'log protokoll fehler warnungen'],
      ['/system/updates', 'Updates', 'download', 'paket xray hysteria debian apt sicherheit version'],
      ['/system/backup', 'Sicherung', 'archive', 'backup export herunterladen einspielen wiederherstellen webdav sftp nas nextcloud'],
    ],
  },
  {
    path: '/settings',
    label: 'Einstellungen',
    icon: 'settings',
    keys: ['server_host', 'alarm:'],
    subs: [
      ['/settings', 'Alle Einstellungen', 'search', 'suchen finden übersicht optionen konfiguration'],
      ['/settings/general', 'Allgemein', 'settings', 'domain server adresse abo port'],
      ['/settings/security', 'Sicherheit', 'lock', 'lokale netze login-sperre fehlversuche'],
      ['/settings/dns', 'DNS', 'globe', 'unbound upstream zwischenspeicher cache ttl'],
      ['/settings/notify', 'E-Mail', 'mail', 'benachrichtigungen smtp mailserver testmail'],
      ['/settings/alarms', 'Alarme', 'alert', 'schwelle cpu speicher datenträger limit warnung'],
      ['/settings/admins', 'Administratoren', 'users', 'admin konten zugänge panel'],
      ['/settings/account', 'Mein Konto', 'user', 'passwort 2fa zwei-faktor totp sitzungen anmeldungen'],
    ],
  },
];

const under = (path, p) => path === p || path.startsWith(p + '/');

// current: Bereich und Unterpunkt einer Adresse; es gewinnt der genaueste Treffer (/servers/wg/3 → WireGuard-Netz)
export function current(path) {
  const area = NAV.find((n) => n.path === '/' + (path.split('/')[1] || ''));
  let sub = null;
  for (const s of area?.subs || []) if ([s[0], ...(s[4] || [])].some((p) => under(path, p)) && (!sub || s[0].length > sub[0].length)) sub = s;
  return { area, sub, title: sub?.[1] || area?.label || 'VPN-Panel' };
}
