// Verzeichnis aller Einstellungen: Grundlage der Seite „Alle Einstellungen“ und der Schnellsuche (Strg+K).
// Neue Einstellung = hier eine Zeile; id = Name des Felds (<Setting id> bzw. data-setting="…"), dorthin wird
// gesprungen und das Feld kurz hervorgehoben.
//   kw: Stichwörter, unter denen man sie sucht · val(s, d): aktueller Wert aus GET /settings (s) und GET /dns (d)
const on = (v) => (v ? 'an' : 'aus');
const n = (v, one, many) => `${v} ${Number(v) === 1 ? one : many}`;
const cut = (v, l = 40) => (v?.length > l ? v.slice(0, l - 1) + '…' : v);
const lines = (v) => (v || '').split(/[\n,]+/).filter((x) => x.trim()).length;

export const SETTINGS = [
  {
    group: 'Allgemein',
    path: '/settings/general',
    icon: 'settings',
    items: [
      { id: 'server_host', label: 'Server-Adresse', kw: 'domain ip host endpunkt links', val: (s) => s.server_host || 'fehlt' },
      { id: 'panel_host', label: 'Panel-Domain', kw: 'webinterface cloudflare', val: (s) => s.panel_host || 'nur per IP' },
      { id: 'sub_host', label: 'Abo-Domain', kw: 'abo-link subscription', val: (s) => s.sub_host || 'wie Panel' },
      { id: 'profile_title', label: 'Name in der App', kw: 'abo titel v2raytun', val: (s) => s.profile_title },
      { id: 'sub_update_interval', label: 'Abo-Aktualisierung', kw: 'stunden intervall', val: (s) => `alle ${s.sub_update_interval} Std.` },
      { id: 'session_hours', label: 'Anmeldung gültig', kw: 'sitzung session abmelden dauer', val: (s) => n(s.session_hours, 'Stunde', 'Stunden') },
      { id: 'trust_cloudflare', label: 'Besucher-IP von Cloudflare', kw: 'cf-connecting-ip proxy', val: (s) => on(s.trust_cloudflare === '1') },
      { id: 'collect_interval', label: 'Statistik-Intervall', kw: 'einsammeln sekunden', val: (s) => `alle ${s.collect_interval} s` },
      { id: 'traffic_retention', label: 'Verlauf aufbewahren', kw: 'statistik tage löschen verkehr', val: (s) => n(s.traffic_retention, 'Tag', 'Tage') },
      { id: 'exit_speedtest', label: 'Geschwindigkeitstest der Ausgänge', kw: 'speedtest messen minuten', val: (s) => (Number(s.exit_speedtest) ? `alle ${s.exit_speedtest} Min.` : 'aus') },
      { id: 'dpi_enabled', label: 'Verkehrsanalyse', kw: 'dpi deep packet inspection anwendungen aufzeichnen datenschutz', val: (s) => on(s.dpi_enabled === '1') },
      { id: 'dpi_hosts', label: 'Zielnamen der Verkehrsanalyse', kw: 'dpi domains hosts datenschutz', val: (s) => on(s.dpi_hosts !== '0') },
      { id: 'dpi_days', label: 'Verkehrsanalyse aufbewahren', kw: 'dpi tage löschen', val: (s) => n(s.dpi_days, 'Tag', 'Tage') },
      { id: 'dpi_skip', label: 'Von der Verkehrsanalyse ausgenommen', kw: 'dpi nutzer ausnahme', val: (s) => (lines(s.dpi_skip) ? n(lines(s.dpi_skip), 'Nutzer', 'Nutzer') : 'niemand') },
      { id: 'out_interface', label: 'Ausgehende Schnittstelle', kw: 'eth0 netzwerkkarte interface', val: (s) => s.out_interface },
      { id: 'public_port', label: 'Öffentlicher TCP-Port', kw: '443 nginx sni', val: (s) => s.public_port },
      { id: 'xray_api', label: 'Xray-API', kw: 'statistik intern', val: (s) => s.xray_api },
    ],
  },
  {
    group: 'Sicherheit',
    path: '/settings/security',
    icon: 'lock',
    items: [
      { id: 'private_block', label: 'Lokale Netze sperren', kw: 'private netze proxmox rfc1918 tailscale', val: (s) => on(s.private_block !== '0') },
      { id: 'private_allow', label: 'Ausnahmen für lokale Netze', kw: 'freigeben private', val: (s) => (lines(s.private_allow) ? n(lines(s.private_allow), 'Eintrag', 'Einträge') : 'keine') },
      { id: 'login_max_fails', label: 'Login-Sperre', kw: 'fehlversuche brute force anmeldung dauer', val: (s) => `nach ${s.login_max_fails} Versuchen` },
      { id: 'login_allow', label: 'Nie gesperrte Adressen', kw: 'ausnahme whitelist login', val: (s) => (lines(s.login_allow) ? n(lines(s.login_allow), 'Eintrag', 'Einträge') : 'keine') },
      { id: 'login_locks', label: 'Gesperrte Adressen', kw: 'ip sperren entsperren' },
    ],
  },
  {
    group: 'DNS',
    path: '/settings/dns',
    icon: 'globe',
    items: [
      { id: 'dns_enabled', label: 'Panel-DNS', kw: 'einschalten ausschalten', val: (s, d) => d && on(d.enabled === '1') },
      { id: 'dns_resolver', label: 'Auflösung', kw: 'unbound rekursiv öffentliche dns-server', val: (s, d) => d && (d.resolver === 'unbound' ? 'Unbound' : 'öffentliche Server') },
      { id: 'dns_upstream', label: 'DNS-Server', kw: 'upstream 1.1.1.1 cloudflare quad9 google', val: (s, d) => cut(d?.upstream) },
      { id: 'dns_strategy', label: 'Verteilung auf die DNS-Server', kw: 'schnellster round robin parallel reihenfolge', val: (s, d) => ({ order: 'Reihenfolge', fastest: 'Schnellster', roundrobin: 'Reihum', parallel: 'Parallel' })[d?.strategy] },
      { id: 'dns_auto', label: 'Schnellste Server automatisch wählen', kw: 'automatik messen', val: (s, d) => d && on(d.auto === '1') },
      { id: 'dns_log_days', label: 'DNS-Protokoll aufbewahren', kw: 'log tage datenschutz', val: (s, d) => d && (Number(d.log_days) ? n(d.log_days, 'Tag', 'Tage') : 'aus') },
      { id: 'dns_cache', label: 'Zwischenspeicher', kw: 'cache ttl größe dauer', val: (s, d) => d && (Number(d.cache_size) ? `${Number(d.cache_size).toLocaleString('de-DE')} Antworten` : 'aus') },
      { id: 'dns_nocache', label: 'Nie zwischenspeichern', kw: 'cache ausnahme dyndns', val: (s, d) => d && (lines(d.nocache) ? n(lines(d.nocache), 'Domain', 'Domains') : 'keine') },
      { id: 'dns_speedtest', label: 'DNS-Speedtest', kw: 'server messen vergleichen liste' },
      { id: 'dns_public', label: 'DNS von außen (Port 53)', path: '/dns/external', kw: 'ohne vpn fernseher freigeben', val: (s, d) => d && on(d.public === '1') },
      { id: 'dns_tls', label: 'Verschlüsselter DNS (DoH/DoT)', path: '/dns/external', kw: 'zertifikat lets encrypt private dns android', val: (s, d) => d && on(d.tls === '1') },
      { id: 'dns_ext_rate', label: 'Schutz vor DNS-Missbrauch', path: '/dns/external', kw: 'begrenzung rate limit any' },
      { id: 'dns_smart_grant', label: 'Proxy-Freigabe über SmartDNS', path: '/dns/smart', kw: 'streaming geräte ohne vpn', val: (s, d) => d && on(d.smart_grant !== '0') },
    ],
  },
  {
    group: 'E-Mail und Alarme',
    path: '/settings/notify',
    icon: 'mail',
    items: [
      { id: 'mail_enabled', label: 'E-Mail-Versand', kw: 'benachrichtigungen einschalten', val: (s) => on(s.mail_enabled === '1') },
      { id: 'smtp_host', label: 'Mailserver', kw: 'smtp port starttls tls passwort testmail', val: (s) => s.smtp_host || 'nicht eingerichtet' },
      { id: 'mail_from', label: 'Absender', kw: 'from adresse', val: (s) => cut(s.mail_from) },
      { id: 'notify_events', label: 'Anlässe für E-Mails', kw: 'ausfall anmeldung update ereignis', val: (s) => `${lines(s.notify_events)} ausgewählt` },
      { id: 'alarms', label: 'Eigene Alarme', path: '/settings/alarms', kw: 'schwelle cpu ram datenträger limit' },
    ],
  },
  {
    group: 'Updates und Sicherung',
    path: '/system/updates',
    icon: 'archive',
    items: [
      { id: 'update_check', label: 'Nach neuen Versionen suchen', kw: 'github online-prüfung', val: (s) => on(s.update_check !== '0') },
      { id: 'pkg_auto', label: 'Debian-Updates automatisch einspielen', kw: 'sicherheitsupdates unattended nacht uhrzeit', val: (s) => ({ 0: 'aus', security: 'Sicherheitsupdates', all: 'alle' })[s.pkg_auto] },
      { id: 'pkg_refresh', label: 'Paketlisten täglich aktualisieren', kw: 'apt-get update', val: (s) => on(s.pkg_refresh === '1') },
      { id: 'backup_export', label: 'Sicherung herunterladen', path: '/system/backup', kw: 'export backup datei' },
      { id: 'backup_remote', label: 'Automatische externe Sicherung', path: '/system/backup', kw: 'nas nextcloud webdav sftp storage box backup' },
      { id: 'backup_auto', label: 'Tägliche Wiederherstellungspunkte', path: '/system/backup', kw: 'backup automatisch behalten', val: (s) => (s.backup_auto !== '0' ? `an, ${s.backup_keep} behalten` : 'aus') },
      { id: 'backup_restore', label: 'Sicherung einspielen', path: '/system/backup', kw: 'restore wiederherstellen import umzug' },
    ],
  },
  {
    group: 'Konten',
    path: '/settings/account',
    icon: 'user',
    items: [
      { id: 'acc_profile', label: 'Benutzername und E-Mail-Adresse', kw: 'profil name benachrichtigungen' },
      { id: 'acc_password', label: 'Passwort ändern', kw: 'kennwort' },
      { id: 'acc_totp', label: 'Zwei-Faktor-Anmeldung', kw: '2fa totp authenticator code' },
      { id: 'acc_sessions', label: 'Angemeldete Sitzungen', kw: 'abmelden geräte' },
      { id: 'admins', label: 'Administratoren', path: '/settings/admins', kw: 'admin anlegen löschen zugang' },
    ],
  },
  {
    group: 'Direkt am Objekt',
    note: 'Gilt je Nutzer, Server oder Ausgang und wird dort eingestellt.',
    icon: 'edit',
    items: [
      { label: 'Ports, Tarnziele und Netze eines Servers', path: '/servers', kw: 'server bearbeiten mtu sni port tunnelnetz' },
      { label: 'Volumen, Tempo und Ablauf eines Nutzers', path: '/users', kw: 'limits drosseln ablaufdatum sperren' },
      { label: 'Tarife', path: '/users/plans', kw: 'limits vorlage' },
      { label: 'Datenlimit eines Ausgangs', path: '/routing/exits', kw: 'volumen drosseln abschalten verbrauch' },
      { label: 'Ausweichen und Wechsel einer Gruppe', path: '/routing/groups', kw: 'failover rotation grenzen' },
      { label: 'Wer welche Filter bekommt', path: '/dns/profiles', kw: 'dns filterprofil zuordnen blockliste' },
      { label: 'Zugriff zwischen WireGuard-Netzen', path: '/servers/access', kw: 'freigabe homelab' },
    ],
  },
];

// flache Liste für die Suche
export const ALL = SETTINGS.flatMap((g) => g.items.map((i) => ({ ...i, group: g.group, icon: g.icon, path: i.path || g.path })));
