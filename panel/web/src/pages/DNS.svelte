<script>
  import { untrack } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import ProtoLogo from '../components/ProtoLogo.svelte';
  import PageHead from '../components/PageHead.svelte';
  import Modal from '../components/Modal.svelte';
  import { confirmDialog } from '../components/Confirm.svelte';
  import { get, post, put, del, run } from '../lib/api.js';
  import { ago, fmtNum, bytes } from '../lib/format.js';
  import { go, toast } from '../lib/state.svelte.js';
  import SearchInput from '../components/SearchInput.svelte';
  import Picker from '../components/Picker.svelte';
  import Info from '../components/Info.svelte';
  import { peerItems, userItems, serverItems } from '../lib/pick.js';
  import DNSExternal from '../components/DNSExternal.svelte';
  import DNSLive from '../components/DNSLive.svelte';
  import DNSListBrowser from '../components/DNSListBrowser.svelte';
  import Board from '../components/Board.svelte';
  import Chart from '../components/Chart.svelte';
  import StatTile from '../components/StatTile.svelte';
  import Donut from '../components/Donut.svelte';
  import SmartStats, { spark } from '../components/SmartStats.svelte';

  let { tab = 'overview' } = $props();

  let d = $state({ settings: {}, info: {}, profiles: [], lists: [], presets: [], choices: { servers: [], users: [], peers: [], groups: [] }, error: '' });
  let loaded = $state(false);

  async function load() {
    d = await get('/dns');
    loaded = true;
  }
  load();

  const TABS = [
    ['overview', 'Übersicht', 'activity'],
    ['log', 'Protokoll', 'list'],
    ['profiles', 'Filterprofile', 'shield'],
    ['lists', 'Blocklisten', 'filter'],
    ['smart', 'SmartDNS', 'route'],
    ['external', 'Ohne VPN', 'globe'],
    ['settings', 'Einstellungen', 'settings'],
  ];
  // unbekannter Tab in der Adresse → erster Tab statt leerer Seite
  $effect(() => {
    if (!TABS.some((t) => t[0] === tab)) go('/dns');
  });

  const peerById = $derived(Object.fromEntries(d.choices.peers.map((p) => [p.id, p])));
  const userById = $derived(Object.fromEntries(d.choices.users.map((u) => [u.id, u])));
  const srvById = $derived(Object.fromEntries(d.choices.servers.map((s) => [s.id, s])));
  const groupById = $derived(Object.fromEntries(d.choices.groups.map((g) => [g.id, g])));
  const dnsPeers = $derived(d.choices.peers.filter((p) => p.protocol === 'wireguard' || p.protocol === 'openvpn'));
  const VIA = { dns: 'Port 53 (Server-IP)', doh: 'DoH-Link (mit Kennung)', dot: 'DoT (mit Kennung)', 'doh-addr': 'DoH ohne Kennung', 'dot-addr': 'DoT ohne Kennung' };
  const extById = $derived(Object.fromEntries((d.ext || []).map((c) => [c.id, c])));
  const peerLabel = (id) => {
    if (id < 0) return `Ohne VPN · ${extById[-id]?.name || `#${-id}`}`;
    const p = peerById[id];
    if (!p) return id ? `Gerät #${id}` : 'unbekannt';
    return `${userById[p.user_id]?.name || '?'} · ${p.name}`;
  };
  // Auswahl mit Suche: Geräte mit Dienst und Server, gleichnamige Geräte unterscheidbar
  const dnsServers = $derived(d.choices.servers.filter((s) => s.protocol === 'wireguard' || s.protocol === 'openvpn'));
  const peerPick = $derived(peerItems(dnsPeers, d.choices.users, d.choices.servers));
  const peerSub = $derived(Object.fromEntries(peerPick.map((i) => [i.value, i])));
  const when = (ts) => (ago(ts) === 'online' ? 'gerade eben' : ago(ts));
  const clock = (ts) => new Date(ts * 1000).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const day = (ts) => new Date(ts * 1000).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' });
  const QTYPE = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS' };
  const ACTION = {
    ok: ['', 'check', 'aufgelöst'],
    cached: ['', 'clock', 'aus Speicher'],
    blocked: ['bad', 'lock', 'gesperrt'],
    rewritten: ['accent', 'route', 'eigene Antwort'],
    error: ['warn', 'alert', 'Fehler'],
  };
  const REFRESH = [
    [0, 'nur von Hand'],
    [6, 'alle 6 Stunden'],
    [12, 'alle 12 Stunden'],
    [24, 'täglich'],
    [168, 'wöchentlich'],
  ];
  const refreshText = (h) => REFRESH.find((r) => r[0] === h)?.[1] || `alle ${h} Stunden`;

  // ---------- Übersicht ----------
  let hours = $state(24);
  let stats = $state(null);
  async function loadStats() {
    stats = await get(`/dns/stats?hours=${hours}`).catch(() => null);
  }
  $effect(() => {
    if (tab === 'overview') {
      hours;
      loadStats();
      const t = setInterval(() => {
        loadStats();
        load();
      }, 15000);
      return () => clearInterval(t);
    }
  });
  const pct = (a, b) => (b ? Math.round((a / b) * 1000) / 10 : 0);
  // Verlauf in gleich langen Abschnitten über die ganze Spanne (auch Zeiten ohne Anfragen):
  // Stunde, bei 7 Tagen 3 Stunden, bei 30 Tagen 12 Stunden. Zeile: [Stunde, Anfragen, gesperrt, Speicher, Fehler, Ø ms]
  const step = $derived((hours <= 24 ? 1 : hours <= 168 ? 3 : 12) * 3600);
  const bars = $derived.by(() => {
    if (!stats) return [];
    const empty = () => ({ tot: 0, bl: 0, cached: 0, ms: 0, w: 0 });
    const last = Math.floor(Date.now() / 1000 / step) * step;
    const by = new Map();
    for (const h of stats.hours) {
      const t = Math.floor(h[0] / step) * step;
      const b = by.get(t) || empty();
      const ok = Math.max(0, h[1] - h[2] - (h[3] || 0) - (h[4] || 0));
      b.tot += h[1];
      b.bl += h[2];
      b.cached += h[3] || 0;
      b.ms += (h[5] || 0) * ok;
      b.w += ok;
      by.set(t, b);
    }
    const out = [];
    for (let t = last - (Math.round((hours * 3600) / step) - 1) * step; t <= last; t += step) {
      const b = by.get(t) || empty();
      out.push({ ts: t * 1000, tot: b.tot, bl: b.bl, cached: b.cached, ok: Math.max(0, b.tot - b.bl - b.cached), ms: b.w ? b.ms / b.w : 0 });
    }
    return out;
  });
  const C_CACHED = 'color-mix(in srgb, var(--accent) 40%, var(--panel))';
  const CHART = [
    { key: 'ok', label: 'Beantwortet', color: 'var(--accent)' },
    { key: 'cached', label: 'Aus dem Speicher', color: C_CACHED },
    { key: 'bl', label: 'Gesperrt', color: 'var(--bad)' },
  ];
  const answers = $derived.by(() => {
    if (!stats) return [];
    const { total, blocked, cached, rewritten, errors } = stats;
    return [
      { label: 'Beantwortet', value: Math.max(0, total - blocked - cached - rewritten - errors), color: 'var(--accent)', onclick: () => showLog('ok') },
      { label: 'Aus dem Speicher', value: cached, color: C_CACHED },
      { label: 'Gesperrt', value: blocked, color: 'var(--bad)', onclick: () => showLog('blocked') },
      { label: 'Eigene Antwort', value: rewritten, color: 'var(--muted)', onclick: () => showLog('rewritten') },
      { label: 'Ohne Antwort', value: errors, color: 'var(--warn)', onclick: () => showLog('error') },
    ];
  });
  // Domains auf den Sperrlisten der aktiven Profile (jede Liste einmal)
  const usedLists = $derived.by(() => {
    const ids = new Set(d.profiles.filter((p) => p.enabled).flatMap((p) => p.lists));
    return d.lists.filter((l) => ids.has(l.id) && l.enabled && l.mode !== 'allow');
  });
  const listTotal = $derived(usedLists.reduce((a, l) => a + (l.total || 0), 0));
  function showLog(action = '', peer = 0) {
    filter = { q: '', peer, action };
    go('/dns/log');
  }
  let allRows = $state({}); // Ranglisten, die ganz aufgeklappt sind

  // Filter vorübergehend aussetzen
  let pauseOpen = $state(false);
  let nowTs = $state(Math.floor(Date.now() / 1000));
  $effect(() => {
    if (!d.paused_until) return;
    const t = setInterval(() => (nowTs = Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(t);
  });
  const pausedFor = $derived(Math.max(0, (d.paused_until || 0) - nowTs));
  const PAUSES = [
    [5, '5 Minuten'],
    [30, '30 Minuten'],
    [60, '1 Stunde'],
    [480, '8 Stunden'],
  ];
  async function pauseFilter(minutes) {
    pauseOpen = false;
    const r = await run(() => post('/dns/pause', { minutes }), minutes ? 'Filter pausiert' : 'Filter wieder eingeschaltet');
    if (r) {
      nowTs = Math.floor(Date.now() / 1000);
      d.paused_until = r.paused_until;
    }
  }

  let check = $state({ peer: 0, name: '' });
  let checkRes = $state(null);
  async function runCheck() {
    checkRes = await run(() => post('/dns/check', { peer: Number(check.peer), name: check.name }));
  }

  // ---------- Protokoll ----------
  let filter = $state({ q: '', peer: 0, action: '' });
  let entries = $state([]);
  let more = $state(false);
  let live = $state(true);
  async function loadLog(append = false) {
    const p = new URLSearchParams({ limit: '200' });
    if (filter.q) p.set('q', filter.q);
    if (Number(filter.peer)) p.set('peer', filter.peer);
    if (filter.action) p.set('action', filter.action);
    if (append && entries.length) p.set('before', entries[entries.length - 1].id);
    const r = await get('/dns/log?' + p).catch(() => ({ entries: [] }));
    entries = append ? [...entries, ...r.entries] : r.entries;
    more = r.entries.length === 200;
  }
  let qTimer;
  $effect(() => {
    if (tab !== 'log') return;
    filter.q;
    filter.peer;
    filter.action;
    clearTimeout(qTimer);
    qTimer = setTimeout(() => loadLog(), 250);
  });
  $effect(() => {
    if (tab !== 'log' || !live) return;
    const t = setInterval(() => loadLog(), 5000);
    return () => clearInterval(t);
  });

  // Schnell sperren/freigeben: Regel in ein Profil schreiben
  let quick = $state(null); // {name, allow}
  let quickProfile = $state(0);
  function openQuick(name, allow) {
    quick = { name, allow };
    quickProfile = d.profiles[0]?.id || 0;
  }
  async function applyQuick() {
    const p = d.profiles.find((x) => x.id === Number(quickProfile));
    if (!p) return;
    const line = quick.allow ? `allow ${quick.name}` : quick.name;
    const rules = (p.rules ? p.rules + '\n' : '') + line;
    if (await run(() => put(`/dns/profiles/${p.id}`, { rules }), quick.allow ? `${quick.name} freigegeben` : `${quick.name} gesperrt`)) {
      quick = null;
      load();
    }
  }

  // ---------- Filterprofile ----------
  let pOpen = $state(false);
  let pCur = $state(null);
  let pf = $state({});
  function openProfile(p = null) {
    pCur = p;
    pf = p
      ? { name: p.name, enabled: p.enabled, lists: [...p.lists], rules: p.rules, assign: [...p.assign], block_doh: p.block_doh, nxdomain: p.nxdomain }
      : { name: d.profiles.length ? '' : 'Standard', enabled: true, lists: d.lists.filter((l) => l.mode === 'block').map((l) => l.id), rules: '', assign: d.profiles.length ? [] : ['global'], block_doh: true, nxdomain: false };
    pOpen = true;
  }
  function toggleList(id) {
    pf.lists = pf.lists.includes(id) ? pf.lists.filter((x) => x !== id) : [...pf.lists, id];
  }
  // [Icon, Text, Protokoll, Zusatz]
  function assignLabel(a) {
    if (a === 'global') return ['globe', 'Alle Geräte', '', ''];
    const [k, idText] = a.split(':');
    const id = Number(idText);
    if (k === 'server') return ['server', srvById[id]?.name || `Server #${id}`, srvById[id]?.protocol || '', 'Server'];
    if (k === 'user') return ['user', userById[id]?.name || `Nutzer #${id}`, '', 'Nutzer'];
    const it = peerSub[id];
    return ['phone', peerLabel(id), it?.proto || '', it?.sub || ''];
  }
  // eine Suche über alle: Server, Nutzer, Geräte
  const assignPick = $derived(
    [
      { value: 'global', label: 'Alle Geräte', icon: 'globe', sub: 'alle WireGuard- und OpenVPN-Geräte', search: 'alle geräte global' },
      ...serverItems(dnsServers, 'server'),
      ...userItems(d.choices.users, 'user', dnsPeers),
      ...peerItems(dnsPeers, d.choices.users, d.choices.servers, 'peer'),
    ].filter((i) => !(pf.assign || []).includes(i.value)),
  );
  function addAssign(it) {
    if (!pf.assign.includes(it.value)) pf.assign = [...pf.assign, it.value];
  }
  // ---------- SmartDNS ----------
  const SMART_PRESETS = [
    ['Netflix', 'netflix.com\nnetflix.net\nnflxvideo.net\nnflximg.net\nnflximg.com\nnflxext.com\nnflxso.net\nfast.com'],
    ['Disney+', 'disneyplus.com\ndisney-plus.net\ndssott.com\nbamgrid.com\ndisneystreaming.com\ndisneynow.com'],
    ['Prime Video', 'primevideo.com\namazonvideo.com\naiv-cdn.net\naiv-delivery.net\npv-cdn.net\nmedia-amazon.com'],
    ['Hulu', 'hulu.com\nhulustream.com\nhuluim.com\nhulu.hb.omtrdc.net'],
    ['Max', 'max.com\nhbomax.com\nhbo.com\nhbomaxcdn.com\ndiscomax.com'],
    ['BBC iPlayer', 'bbc.co.uk\nbbc.com\nbbci.co.uk\nbbc.net.uk\nbidi.net.uk'],
    ['YouTube', 'youtube.com\ngooglevideo.com\nytimg.com\nyoutubei.googleapis.com\nyoutube-nocookie.com'],
    ['Spotify', 'spotify.com\nscdn.co\nspotifycdn.com\nspotilocal.com'],
    ['ChatGPT', 'openai.com\nchatgpt.com\noaistatic.com\noaiusercontent.com'],
  ];
  const groupOpts = $derived(d.choices.groups || []);
  const smartProfiles = $derived(d.smart || []);
  let sOpen = $state(false);
  let sCur = $state(null);
  let sm = $state({ name: '', enabled: true, assign: [], routes: [] });
  function openSmart(p = null) {
    sCur = p;
    sm = p
      ? { name: p.name, enabled: p.enabled, assign: [...p.assign], routes: p.routes.map((x) => ({ group: x.group, domains: x.domains.join('\n') })) }
      : { name: smartProfiles.length ? '' : 'Streaming', enabled: true, assign: smartProfiles.length ? [] : ['global'], routes: [] };
    if (!p && groupOpts.length) addSmart(null);
    sOpen = true;
  }
  function addSmart(preset) {
    const g = groupOpts.find((x) => x.enabled) || groupOpts[0];
    if (preset) {
      // in die erste Zeile dieser Gruppe einfügen (bzw. die erste leere Zeile füllen)
      const row = sm.routes.find((r) => r.group === g?.id) || sm.routes.find((r) => !r.domains.trim());
      if (row) {
        const have = new Set(row.domains.split(/\s+/).filter(Boolean));
        row.domains = [...have, ...presetDomains(preset).filter((x) => !have.has(x))].join('\n');
        return;
      }
    }
    sm.routes = [...sm.routes, { group: g?.id || 0, domains: preset ? presetDomains(preset).join('\n') : '' }];
  }
  // Vorlage: jede Domain genau und mit allen Unterdomains (*.)
  const presetDomains = (preset) => preset[1].split('\n').flatMap((x) => [x, '*.' + x]);
  const smartCount = (t) => (t || '').split(/[\s,;]+/).filter((x) => x && !x.startsWith('#')).length;
  async function saveSmart() {
    const body = $state.snapshot(sm);
    body.routes = body.routes.filter((r) => r.domains.trim()).map((r) => ({ group: Number(r.group), domains: r.domains }));
    const r = sCur ? await run(() => put(`/dns/smart/${sCur.id}`, body), 'SmartDNS-Profil gespeichert') : await run(() => post('/dns/smart', body), 'SmartDNS-Profil angelegt');
    if (r) {
      sOpen = false;
      load();
    }
  }
  async function toggleSmart(p) {
    if (await run(() => put(`/dns/smart/${p.id}`, { enabled: !p.enabled }), p.enabled ? 'SmartDNS-Profil deaktiviert' : 'SmartDNS-Profil aktiviert')) load();
  }
  async function removeSmart(p) {
    if (!(await confirmDialog({ title: `SmartDNS-Profil ${p.name} löschen?`, text: 'Die Domains laufen danach wieder direkt (oder über ein anderes passendes SmartDNS-Profil).', ok: 'Löschen', danger: true }))) return;
    if (await run(() => del(`/dns/smart/${p.id}`), 'SmartDNS-Profil gelöscht')) load();
  }
  // Zuordnung: alle, alle mit/ohne VPN, Server, Nutzer, Gerät (alle Protokolle), Gerät ohne VPN
  const SMART_SCOPES = {
    global: ['globe', 'Alle Geräte', 'mit und ohne VPN'],
    vpn: ['shield', 'Alle VPN-Geräte', 'WireGuard, OpenVPN, VLESS …'],
    ext: ['laptop', 'Alle Geräte ohne VPN', 'DNS von außen, DoH/DoT'],
  };
  const allPeerPick = $derived(peerItems(d.choices.peers, d.choices.users, d.choices.servers));
  const allPeerSub = $derived(Object.fromEntries(allPeerPick.map((i) => [i.value, i])));
  function smartLabel(a) {
    if (SMART_SCOPES[a]) return [SMART_SCOPES[a][0], SMART_SCOPES[a][1], '', SMART_SCOPES[a][2]];
    const [k, idText] = a.split(':');
    const id = Number(idText);
    if (k === 'client') return ['laptop', extById[id]?.name || `Gerät #${id}`, '', 'ohne VPN'];
    if (k === 'peer') {
      const it = allPeerSub[a] || allPeerSub[id];
      const p = peerById[id];
      return ['phone', p ? `${userById[p.user_id]?.name || '?'} · ${p.name}` : `Gerät #${id}`, it?.proto || p?.protocol || '', it?.sub || ''];
    }
    return assignLabel(a);
  }
  const smartPick = $derived(
    [
      ...Object.entries(SMART_SCOPES).map(([value, [icon, label, sub]]) => ({ value, label, icon, sub, search: `${label} ${sub} alle global` })),
      ...(d.ext || []).map((c) => ({ value: `client:${c.id}`, label: c.name, icon: 'laptop', sub: 'Gerät ohne VPN', search: `${c.name} ohne vpn extern doh dot` })),
      ...serverItems(d.choices.servers, 'server'),
      ...userItems(d.choices.users, 'user', d.choices.peers),
      ...peerItems(d.choices.peers, d.choices.users, d.choices.servers, 'peer'),
    ].filter((i) => !(sm.assign || []).includes(i.value)),
  );
  function addSmartAssign(it) {
    if (!sm.assign.includes(it.value)) sm.assign = [...sm.assign, it.value];
  }
  let liveSmart = $state(null); // Proxy-Zustand, live nachgeladen
  const smartState = $derived(liveSmart || d.smart_state || {});
  // ---------- SmartDNS-Statistik ----------
  let sStats = $state([]);
  let statOpen = $state(false);
  let statID = $state(0);
  const statById = $derived(Object.fromEntries(sStats.map((x) => [x.id, x])));
  const statCur = $derived(statById[statID]);
  const SMART_LIVE = 5; // Sekunden – der Proxy zählt ebenfalls alle 5 Sekunden
  let smartAt = $state(0);
  let smartReq = 0; // Start der letzten Abfrage (gegen doppelte Abfragen)
  async function loadSmartStats() {
    smartReq = Date.now();
    const [st, tls] = await Promise.all([get('/dns/smart/stats').catch(() => null), get('/dns/tls').catch(() => null)]);
    if (st) sStats = st;
    if (tls?.smart) liveSmart = tls.smart;
    if (st) smartAt = Date.now();
  }
  // live: alle paar Sekunden neu laden, solange die Seite sichtbar ist
  $effect(() => {
    if (tab !== 'smart') return;
    untrack(loadSmartStats); // nur von „tab“ abhängig, nicht von dem, was beim Laden gelesen wird
    const t = setInterval(() => document.visibilityState === 'visible' && loadSmartStats(), SMART_LIVE * 1000);
    // zurück im Tab → sofort aktuell (nicht öfter als alle 2 Sekunden)
    const onVis = () => document.visibilityState === 'visible' && Date.now() - smartReq > 2000 && loadSmartStats();
    document.addEventListener('visibilitychange', onVis);
    return () => {
      clearInterval(t);
      document.removeEventListener('visibilitychange', onVis);
    };
  });
  async function resetSmartStats(id) {
    const name = id ? statById[id]?.name : '';
    if (!(await confirmDialog({ title: 'Statistik zurücksetzen?', text: id ? `Alle Zahlen des Profils „${name}“ werden gelöscht.` : 'Alle Zahlen aller SmartDNS-Profile werden gelöscht.', ok: 'Zurücksetzen', danger: true }))) return;
    if (await run(() => post('/dns/smart/stats/reset', { id }), 'Statistik zurückgesetzt')) loadSmartStats();
  }

  async function setSmartGrant(on) {
    if (await run(() => put('/dns/settings', { smart_grant: on }), on ? 'Proxy-Freigabe eingeschaltet' : 'Proxy-Freigabe ausgeschaltet')) load();
  }
  const sum24 = $derived(sStats.reduce((a, x) => ({ q: a.q + x.q24, b: a.b + x.bytes24, unused: a.unused + (x.queries ? x.unused.length : 0), err: a.err + x.errors }), { q: 0, b: 0, unused: 0, err: 0 }));
  const sparkPath = (vals, w = 120, h = 26) => {
    const m = Math.max(1, ...vals);
    const step = w / Math.max(1, vals.length - 1);
    return vals.map((v, i) => `${i ? 'L' : 'M'}${(i * step).toFixed(1)},${(h - 2 - (v / m) * (h - 4)).toFixed(1)}`).join(' ');
  };

  async function saveProfile() {
    const body = $state.snapshot(pf);
    const r = pCur ? await run(() => put(`/dns/profiles/${pCur.id}`, body), 'Profil gespeichert') : await run(() => post('/dns/profiles', body), 'Profil angelegt');
    if (r) {
      pOpen = false;
      load();
    }
  }
  async function toggleProfile(p) {
    if (await run(() => put(`/dns/profiles/${p.id}`, { enabled: !p.enabled }), p.enabled ? 'Profil deaktiviert' : 'Profil aktiviert')) load();
  }
  async function removeProfile(p) {
    if (!(await confirmDialog({ title: `Profil ${p.name} löschen?`, text: 'Geräte mit diesem Profil werden danach nicht mehr gefiltert (oder bekommen das nächste passende Profil).', ok: 'Löschen', danger: true }))) return;
    if (await run(() => del(`/dns/profiles/${p.id}`), 'Profil gelöscht')) load();
  }
  const ruleCount = (t) => (t || '').split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean).length;

  // ---------- Blocklisten ----------
  let lOpen = $state(false);
  let lCur = $state(null);
  let lf = $state({});
  // Profile, in denen eine neue Liste gleich landet: die für alle Geräte, sonst das einzige Profil
  const globalProfiles = $derived(d.profiles.filter((p) => p.assign.includes('global')));
  function defaultProfiles() {
    if (globalProfiles.length) return globalProfiles.map((p) => p.id);
    return d.profiles.length === 1 ? [d.profiles[0].id] : [];
  }
  function openList(l = null, preset = null) {
    lCur = l;
    lf = l
      ? { name: l.name, enabled: l.enabled, mode: l.mode, url: l.url, refresh: l.refresh, entries: l.entries.join('\n'), profiles: d.profiles.filter((p) => p.lists.includes(l.id)).map((p) => p.id), mkStd: false }
      : { name: preset?.name || '', enabled: true, mode: 'block', url: preset?.url || '', refresh: 24, entries: '', profiles: defaultProfiles(), mkStd: !d.profiles.length };
    lOpen = true;
  }
  function toggleLP(id) {
    lf.profiles = lf.profiles.includes(id) ? lf.profiles.filter((x) => x !== id) : [...lf.profiles, id];
  }
  // Liste in die gewählten Profile eintragen bzw. austragen (oder Profil „Standard“ anlegen)
  async function syncProfiles(listId, want, mkStd) {
    if (mkStd && !d.profiles.length) {
      await run(() => post('/dns/profiles', { name: 'Standard', enabled: true, lists: [listId], rules: '', assign: ['global'], block_doh: true, nxdomain: false }), 'Profil „Standard“ für alle Geräte angelegt');
      return;
    }
    for (const p of d.profiles) {
      const has = p.lists.includes(listId);
      const on = want.includes(p.id);
      if (has === on) continue;
      const lists = on ? [...p.lists, listId] : p.lists.filter((x) => x !== listId);
      await run(() => put(`/dns/profiles/${p.id}`, { lists }));
    }
  }
  async function saveList() {
    const { profiles, mkStd, ...rest } = $state.snapshot(lf);
    const body = { ...rest, refresh: Number(rest.refresh) || 0 };
    const r = lCur ? await run(() => put(`/dns/lists/${lCur.id}`, body), 'Liste gespeichert') : await run(() => post('/dns/lists', body), 'Liste angelegt – wird geladen');
    if (r) {
      await syncProfiles(lCur ? lCur.id : r.id, profiles, mkStd);
      lOpen = false;
      load();
      setTimeout(load, 3000);
    }
  }
  // Übersicht „So wird gefiltert“: Listen ohne Profil wirken nicht
  const unusedLists = $derived(d.lists.filter((l) => l.enabled && !d.profiles.some((p) => p.enabled && p.lists.includes(l.id))));
  const activeProfiles = $derived(d.profiles.filter((p) => p.enabled));
  async function addUnusedTo(p) {
    if (await run(() => put(`/dns/profiles/${p.id}`, { lists: [...new Set([...p.lists, ...unusedLists.map((l) => l.id)])] }), `Listen in „${p.name}“ aufgenommen`)) load();
  }
  const listDomains = (p) => p.lists.reduce((a, id) => a + (d.lists.find((l) => l.id === id && l.enabled)?.total || 0), 0);
  let busy = $state(0);
  async function refreshList(l) {
    busy = l.id;
    await run(() => post(`/dns/lists/${l.id}/refresh`, {}), 'Liste neu geladen');
    busy = 0;
    load();
  }
  async function toggleDNSList(l) {
    if (await run(() => put(`/dns/lists/${l.id}`, { enabled: !l.enabled }), l.enabled ? 'Liste deaktiviert' : 'Liste aktiviert')) load();
  }
  async function removeList(l) {
    if (!(await confirmDialog({ title: `Liste ${l.name} löschen?`, ok: 'Löschen', danger: true }))) return;
    if (await run(() => del(`/dns/lists/${l.id}`), 'Liste gelöscht')) load();
  }
  const usedPresets = $derived(new Set(d.lists.map((l) => l.url)));

  // ---------- Blocklisten durchsuchen und anpassen ----------
  let br = $state({ open: false, list: null, preset: null, start: '' });
  const browse = (list, start = '') => (br = { open: true, list, preset: null, start });
  const preview = (preset) => (br = { open: true, list: null, preset, start: '' });
  let gq = $state('');
  let gres = $state(null);
  let gbusy = $state(false);
  let gtimer = 0;
  $effect(() => {
    const q = gq.trim();
    clearTimeout(gtimer);
    if (q.length < 2) {
      gres = null;
      return;
    }
    gtimer = setTimeout(async () => {
      gbusy = true;
      try {
        const r = await get(`/dns/lists/search?q=${encodeURIComponent(q)}`);
        if (gq.trim() === q) gres = r.lists;
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        gbusy = false;
      }
    }, 300);
    return () => clearTimeout(gtimer);
  });
  const listById = $derived(Object.fromEntries(d.lists.map((l) => [l.id, l])));
  $effect(() => {
    if (tab !== 'lists') return;
    const t = setInterval(() => !lOpen && load(), 15000);
    return () => clearInterval(t);
  });

  // ---------- Einstellungen ----------
  let sf = $state(null);
  $effect(() => {
    if (loaded && !sf)
      sf = {
        enabled: d.settings.enabled === '1',
        upstream: d.settings.upstream,
        log_days: Number(d.settings.log_days),
        cache_size: Number(d.settings.cache_size ?? 50000),
        ttl_min: Number(d.settings.ttl_min || 0),
        ttl_max: Number(d.settings.ttl_max || 86400),
        nocache: d.settings.nocache || '',
        strategy: d.settings.strategy || 'order',
        resolver: d.settings.resolver || 'upstream',
        auto: d.settings.auto === '1',
        auto_hours: Number(d.settings.auto_hours || 24),
        auto_count: Number(d.settings.auto_count || 2),
      };
  });
  const STRATEGY = [
    ['order', 'Reihenfolge', 'Der erste Server antwortet; die weiteren nur, wenn er ausfällt.'],
    ['fastest', 'Schnellster', 'Zuerst der Server mit der besten gemessenen Antwortzeit (wird laufend gemessen).'],
    ['roundrobin', 'Reihum (Round Robin)', 'Anfragen gleichmäßig verteilen – keiner der Anbieter sieht alles. Deutlich langsamere Server setzen aus.'],
    ['parallel', 'Parallel', 'An bis zu drei Server gleichzeitig, die erste Antwort gilt – am schnellsten, mehr Last.'],
  ];
  const TTLS = [
    [0, 'wie vom Server'],
    [30, '30 Sekunden'],
    [60, '1 Minute'],
    [300, '5 Minuten'],
    [600, '10 Minuten'],
    [1800, '30 Minuten'],
    [3600, '1 Stunde'],
    [21600, '6 Stunden'],
    [86400, '1 Tag'],
  ];
  const CACHES = [
    [0, 'aus'],
    [5000, '5 000 Antworten'],
    [20000, '20 000 Antworten'],
    [50000, '50 000 Antworten'],
    [100000, '100 000 Antworten'],
    [250000, '250 000 Antworten'],
  ];
  // DNS-Speedtest
  let speed = $state(null);
  let speedBusy = $state(false);
  async function runSpeed() {
    speedBusy = true;
    const r = await run(() => post('/dns/speedtest', {}));
    speedBusy = false;
    if (r) speed = r.results;
  }
  // Liste der Server für Speedtest und automatische Wahl
  const cands = $derived(
    (d.settings.candidates || '')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const i = l.indexOf(' ');
        return i < 0 ? { addr: l, name: l } : { addr: l.slice(0, i), name: l.slice(i + 1) };
      }),
  );
  const candSet = $derived(new Set(cands.map((c) => c.addr)));
  let newCand = $state({ addr: '', name: '' });
  async function saveCands(list, msg) {
    const text = list.map((c) => `${c.addr} ${c.name}`).join('\n');
    if (await run(() => put('/dns/settings', { candidates: text }), msg)) {
      await load();
      return true;
    }
    return false;
  }
  async function addCand() {
    const addr = newCand.addr.trim();
    if (!addr) return;
    if (await saveCands([...cands, { addr, name: newCand.name.trim() || addr }], 'Server hinzugefügt')) newCand = { addr: '', name: '' };
  }
  async function dropCand(addr) {
    if ((await saveCands(cands.filter((c) => c.addr !== addr), 'Server entfernt')) && speed) speed = speed.filter((x) => x.addr !== addr || x.current);
  }
  async function resetCands() {
    if (!(await confirmDialog({ title: 'Liste zurücksetzen?', text: 'Die eingebaute Liste bekannter DNS-Server wird wiederhergestellt.', ok: 'Zurücksetzen' }))) return;
    if (await run(() => put('/dns/settings', { candidates: '' }), 'Liste zurückgesetzt')) load();
  }
  const isLocal = (a) => a.startsWith('127.') || a.startsWith('[::1]');
  const KNOWN_DNS = { '127.0.0.1:5335': 'Unbound', '1.1.1.1': 'Cloudflare', '1.0.0.1': 'Cloudflare', '8.8.8.8': 'Google', '8.8.4.4': 'Google', '9.9.9.9': 'Quad9', '149.112.112.112': 'Quad9', '94.140.14.140': 'AdGuard', '208.67.222.222': 'OpenDNS', '76.76.2.0': 'Control D', '185.222.222.222': 'DNS.SB' };
  const srvHost = (a) => a.replace(/:53$/, '');
  const ubgNames = $derived(Object.fromEntries((d.unbound?.groups || []).map((g) => [g.addr, `Unbound · ${g.name}`])));
  const srvName = (a) => ubgNames[a] || KNOWN_DNS[srvHost(a)] || srvHost(a);
  // automatische Wahl
  let autoBusy = $state(false);
  async function autoNow() {
    autoBusy = true;
    const r = await run(() => post('/dns/auto', {}));
    autoBusy = false;
    if (r) {
      await load();
      sf = null;
    }
  }
  const HOURS = [
    [1, 'stündlich'],
    [6, 'alle 6 Stunden'],
    [12, 'alle 12 Stunden'],
    [24, 'täglich'],
    [72, 'alle 3 Tage'],
    [168, 'wöchentlich'],
  ];
  function useServers(n) {
    sf.upstream = speed
      .filter((x) => x.ok)
      .slice(0, n)
      .map((x) => x.addr)
      .join(', ');
  }
  async function saveSettings() {
    const body = $state.snapshot(sf);
    body.log_days = Number(body.log_days) || 0;
    for (const k of ['cache_size', 'ttl_min', 'ttl_max']) body[k] = Number(body[k]) || 0;
    if (body.log_days === 0 && Number(d.settings.log_days) > 0) {
      if (!(await confirmDialog({ title: 'Protokoll abschalten?', text: 'Das vorhandene DNS-Protokoll wird gelöscht.', ok: 'Abschalten', danger: true }))) return;
    }
    if (await run(() => put('/dns/settings', body), 'DNS-Einstellungen gespeichert')) load();
  }
</script>

<PageHead title={tab === 'overview' ? 'DNS' : `DNS · ${TABS.find((t) => t[0] === tab)?.[1]}`} subtitle="Eigener DNS für WireGuard- und OpenVPN-Geräte">
  {#if tab === 'profiles'}<button class="btn primary" onclick={() => openProfile()}><Icon name="plus" size={16} /> Profil anlegen</button>{/if}
  {#if tab === 'lists'}<button class="btn primary" onclick={() => openList()}><Icon name="plus" size={16} /> Liste anlegen</button>{/if}
  {#if tab === 'smart'}<button class="btn primary" onclick={() => openSmart()} disabled={!groupOpts.length}><Icon name="plus" size={16} /> Profil anlegen</button>{/if}
</PageHead>

<div class="tabs pagetabs">
  {#each TABS as [id, label, icon]}
    <button class:active={tab === id} onclick={() => go(id === 'overview' ? '/dns' : `/dns/${id}`)}><Icon name={icon} size={14} /> {label}</button>
  {/each}
</div>

{#if d.error}<div class="notice bad" style="margin-bottom:16px"><Icon name="alert" /><span>{d.error}</span></div>{/if}

{#if loaded && d.settings.enabled !== '1'}
  <div class="notice warn" style="margin-bottom:16px">
    <Icon name="alert" />
    <span>Der Panel-DNS ist ausgeschaltet – Geräte fragen ihre eingetragenen DNS-Server direkt (Filter und Protokoll wirken nicht). <a href="#/dns/settings">Einschalten</a></span>
  </div>
{/if}

{#if tab === 'overview'}
  <div class="row wrap" style="gap:10px;margin-bottom:14px">
    <span class="badge {d.info.running ? 'ok' : d.dry_run ? 'muted' : 'warn'}">
      <span class="dot" class:on={d.info.running}></span>
      {d.info.running ? 'Läuft' : d.dry_run ? 'Testmodus – läuft nicht' : 'Läuft nicht'}
    </span>
    <span class="muted small">{fmtNum(d.info.devices)} {d.info.devices === 1 ? 'Gerät nutzt' : 'Geräte nutzen'} den Panel-DNS · {fmtNum(d.info.cached)} Antworten im Speicher{#if d.info.last}&nbsp;· letzte Anfrage {when(d.info.last)}{/if}</span>
    <span class="grow"></span>
    {#if activeProfiles.length && !pausedFor}
      <div class="pausewrap">
        <button class="btn sm" onclick={() => (pauseOpen = !pauseOpen)} aria-expanded={pauseOpen} title="Sperren aller Filterprofile vorübergehend aussetzen"><Icon name="pause" size={14} /> Filter pausieren</button>
        {#if pauseOpen}
          <div class="pausemenu">
            {#each PAUSES as [m, l]}<button onclick={() => pauseFilter(m)}>{l}</button>{/each}
          </div>
        {/if}
      </div>
    {/if}
    <div class="segmented">
      {#each [[24, '24 h'], [168, '7 Tage'], [720, '30 Tage']] as [h, label]}
        <button class:active={hours === h} onclick={() => (hours = h)}>{label}</button>
      {/each}
    </div>
  </div>

  {#if pausedFor}
    <div class="notice warn" style="margin-bottom:14px">
      <Icon name="pause" />
      <span class="grow"><b>Filter pausiert</b> – noch {pausedFor >= 3600 ? `${Math.floor(pausedFor / 3600)}:${String(Math.floor((pausedFor % 3600) / 60)).padStart(2, '0')} Std.` : `${Math.floor(pausedFor / 60)}:${String(pausedFor % 60).padStart(2, '0')} Min.`} wird nichts gesperrt. Danach schaltet er sich von selbst wieder ein.</span>
      <button class="btn sm primary" onclick={() => pauseFilter(0)}>Jetzt einschalten</button>
    </div>
  {/if}

  {#snippet more(id, n)}
    {#if n > 8}<button class="morebtn small" onclick={() => (allRows[id] = !allRows[id])}>{allRows[id] ? 'Weniger zeigen' : `Alle ${n} zeigen`}</button>{/if}
  {/snippet}
  {#snippet toplist(title, rows, bl)}
    <div class="card">
      <div class="card-head"><h3>{title}</h3></div>
      <div class="toplist">
        {#each allRows[title] ? rows : rows.slice(0, 8) as r}
          <div class="toprow rank" style="--p:{pct(r.count, rows[0].count)}%" class:red={bl}>
            <span class="small ellipsis grow" title={r.name}>{r.name}</span>
            <span class="small num2">{fmtNum(r.count)}</span>
            <span class="tiny muted num">{pct(r.count, bl ? stats.blocked : stats.total)} %</span>
            <button class="btn sm icon ghost" title={bl ? 'Freigeben' : 'Sperren'} onclick={() => openQuick(r.name, bl)}><Icon name={bl ? 'check' : 'lock'} size={13} /></button>
          </div>
        {:else}
          <div class="muted small" style="padding:12px 14px">Noch nichts.</div>
        {/each}
        {@render more(title, rows.length)}
      </div>
    </div>
  {/snippet}
  {#snippet w_live()}
    <DNSLive />
  {/snippet}
  {#snippet w_filter()}
  <div class="card filtercard">
    <div class="card-head">
      <h3>
        So wird gefiltert
        <Info title="Blocklisten und Filterprofile" wide>
          <p><b>Blocklisten</b> sagen, <i>was</i> gesperrt wird – große Sammlungen von Domains (Werbung, Tracker, …), die der Server regelmäßig neu lädt.</p>
          <p><b>Filterprofile</b> sagen, <i>für wen</i> welche Listen gelten – plus eigene Regeln (sperren, freigeben, eigene Antworten). So bekommt z. B. ein Profil „Kinder“ strengere Listen als „Standard“.</p>
          <p>Eine Liste wirkt erst, wenn sie in einem aktiven Profil steckt. Beim Anlegen einer Liste kannst du die Profile gleich mit auswählen; gibt es noch keins, legt das Panel „Standard“ für alle Geräte an.</p>
          <p>Für jedes Gerät gilt genau ein Profil: Gerät vor Nutzer vor Server vor „Alle Geräte“.</p>
        </Info>
      </h3>
      <button class="btn sm" onclick={() => go('/dns/lists')}><Icon name="filter" size={14} /> Blocklisten</button>
    </div>
    <div class="card-pad stack" style="gap:8px;padding-top:0">
      {#if loaded && !activeProfiles.length}
        <div class="notice warn small">
          <Icon name="alert" size={16} />
          <span>Es wird noch nichts gefiltert – kein aktives Filterprofil.{#if d.lists.length}&nbsp;{d.lists.length} {d.lists.length === 1 ? 'Liste ist' : 'Listen sind'} angelegt, aber keinem Profil zugeordnet.{/if}</span>
          <button class="btn sm primary" onclick={() => openProfile()}>Profil „Standard“ anlegen</button>
        </div>
      {/if}
      {#each activeProfiles as p}
        <div class="fline">
          <Icon name="shield" size={15} />
          <button class="linkbtn strong" onclick={() => openProfile(p)}>{p.name}</button>
          <Icon name="arrow-right" size={13} />
          {#each p.assign.slice(0, 4) as a}
            {@const [ic, label] = assignLabel(a)}
            <span class="badge"><Icon name={ic} size={12} /> {label}</span>
          {:else}
            <span class="warn-t small">noch niemandem zugeordnet</span>
          {/each}
          {#if p.assign.length > 4}<span class="muted small">+{p.assign.length - 4}</span>{/if}
          <span class="muted small">· {p.lists.length} {p.lists.length === 1 ? 'Liste' : 'Listen'} ({fmtNum(listDomains(p))} Domains) · {ruleCount(p.rules)} eigene Regeln{p.block_doh ? ' · DoH gesperrt' : ''}</span>
        </div>
      {/each}
      {#if unusedLists.length && activeProfiles.length}
        <div class="notice warn small">
          <Icon name="alert" size={16} />
          <span>{unusedLists.map((l) => l.name).join(', ')} {unusedLists.length === 1 ? 'steckt' : 'stecken'} in keinem aktiven Profil und {unusedLists.length === 1 ? 'wirkt' : 'wirken'} nicht.</span>
          {#each (globalProfiles.length ? globalProfiles : activeProfiles).filter((p) => p.enabled).slice(0, 2) as p}
            <button class="btn sm" onclick={() => addUnusedTo(p)}>In „{p.name}“ aufnehmen</button>
          {/each}
        </div>
      {/if}
    </div>
  </div>
  {/snippet}
  {#snippet w_requests()}
    <StatTile label="Anfragen" value={fmtNum(stats.total)} sub="von {fmtNum(stats.clients || 0)} {stats.clients === 1 ? 'Gerät' : 'Geräten'}" icon="activity" tone="accent" points={bars.map((b) => b.tot)} href="#/dns/log" onclick={() => showLog()} />
  {/snippet}
  {#snippet w_blocked()}
    <StatTile label="Gesperrt" value={fmtNum(stats.blocked)} sub="{pct(stats.blocked, stats.total)} % der Anfragen" icon="lock" tone="bad" points={bars.map((b) => b.bl)} href="#/dns/log" onclick={() => showLog('blocked')} />
  {/snippet}
  {#snippet w_listed()}
    <StatTile label="Domains auf Blocklisten" value={fmtNum(listTotal)} sub="{usedLists.length} {usedLists.length === 1 ? 'Liste' : 'Listen'} in {activeProfiles.length} {activeProfiles.length === 1 ? 'Profil' : 'Profilen'}" icon="filter" tone="ok" href="#/dns/lists" />
  {/snippet}
  {#snippet w_cached()}
    <div class="card card-pad"><div class="muted tiny">Aus dem Speicher</div><div class="kpi">{pct(stats.cached, stats.total)} %</div></div>
  {/snippet}
  {#snippet w_avgms()}
    <StatTile label="Ø Antwortzeit" value={fmtNum(Math.round(stats.avg_ms))} unit="ms" sub="{pct(stats.cached, stats.total)} % aus dem Speicher" icon="clock" tone="warn" points={bars.map((b) => b.ms)} href="#/dns/settings" />
  {/snippet}
  {#snippet w_chart()}
    <Chart id="dns-verlauf" title="Anfragen" sub={hours <= 24 ? 'je Stunde' : `je ${step / 3600} Stunden`} series={CHART} points={bars} kinds={['bars', 'area', 'line']} bucket={step * 1000} from={bars[0]?.ts || 0} to={bars.length ? bars[bars.length - 1].ts + step * 1000 : 0} height={210} stack legend="sum">
      {#snippet children()}{#if !stats.total}<div class="muted small">Im gewählten Zeitraum keine Anfragen protokolliert.</div>{/if}{/snippet}
    </Chart>
  {/snippet}
  {#snippet w_answers()}
    <div class="card">
      <div class="card-head"><h3>Antworten <Info title="Antworten" text="Wie die Anfragen beantwortet wurden: von einem DNS-Server, aus dem Zwischenspeicher, gesperrt durch ein Filterprofil oder mit einer eigenen Antwort (auch SmartDNS). Anklicken öffnet das Protokoll dazu." /></h3></div>
      <Donut items={answers} center="{pct(stats.blocked, stats.total)} %" centerSub="gesperrt" />
    </div>
  {/snippet}
  {#snippet w_topdomains()}
    {@render toplist('Häufigste Domains', stats.top_domains, false)}
  {/snippet}
  {#snippet w_topblocked()}
    {@render toplist('Am häufigsten gesperrt', stats.top_blocked, true)}
  {/snippet}
  {#snippet w_clients()}
    <div class="card">
      <div class="card-head"><h3>Aktivste Geräte</h3><span class="tiny muted">gesperrt</span></div>
      <div class="toplist">
        {#each allRows.clients ? stats.top_clients : stats.top_clients.slice(0, 8) as r}
          <button class="toprow linkrow rank" style="--p:{pct(r.count, stats.top_clients[0].count)}%" title="Protokoll dieses Geräts öffnen" onclick={() => showLog('', r.peer_id)}>
            <span class="small ellipsis grow">{peerLabel(r.peer_id)}</span>
            <span class="small num2">{fmtNum(r.count)}</span>
            <span class="tiny num {r.blocked ? 'bad-text' : 'muted'}" title="{fmtNum(r.blocked || 0)} gesperrt">{pct(r.blocked || 0, r.count)} %</span>
          </button>
        {:else}
          <div class="muted small" style="padding:12px 14px">Noch nichts.</div>
        {/each}
        {@render more('clients', stats.top_clients.length)}
      </div>
    </div>
  {/snippet}
  {#snippet w_domains()}
    <div class="card card-pad"><div class="muted tiny">Verschiedene Domains</div><div class="kpi">{fmtNum(stats.domains || 0)}</div><div class="tiny muted">von {fmtNum(stats.clients || 0)} {stats.clients === 1 ? 'Gerät' : 'Geräten'}</div></div>
  {/snippet}
  {#snippet w_latency()}
    <div class="card card-pad"><div class="muted tiny">Antwortzeit Median / 95 % <Info title="Antwortzeit" text="Nur Anfragen, die das Panel bei einem DNS-Server nachfragen musste. 95 % = so schnell waren 95 von 100 Antworten." /></div><div class="kpi">{fmtNum(stats.p50 || 0)} <span class="tiny muted">/ {fmtNum(stats.p95 || 0)} ms</span></div></div>
  {/snippet}
  {#snippet w_nxdomain()}
    <div class="card card-pad"><div class="muted tiny">„Gibt es nicht“ (NXDOMAIN) <Info title="NXDOMAIN" text="Namen, die es nicht gibt (Tippfehler, abgeschaltete Dienste, Suchanfragen von Geräten). Gesperrte Namen zählen hier nicht mit." /></div><div class="kpi">{pct(stats.nxdomain || 0, stats.total)} %</div><div class="tiny muted">{fmtNum(stats.nxdomain || 0)} Anfragen</div></div>
  {/snippet}
  {#snippet w_errors()}
    <div class="card card-pad"><div class="muted tiny">Fehler (keine Antwort, SERVFAIL)</div><div class="kpi" class:bad-text={stats.errors + (stats.servfail || 0) > 0}>{pct(stats.errors + (stats.servfail || 0), stats.total)} %</div><div class="tiny muted">{fmtNum(stats.errors)} ohne Antwort · {fmtNum(stats.servfail || 0)} SERVFAIL</div></div>
  {/snippet}
  {#snippet w_qtypes()}
    <div class="card">
      <div class="card-head"><h3>Abfragetypen <Info title="Abfragetypen" text="A = IPv4-Adresse, AAAA = IPv6-Adresse, HTTPS/SVCB = Verbindungshinweise für Browser, PTR = Rückwärtsauflösung, TXT/SRV = Dienstinfos." /></h3></div>
      <div class="toplist">
        {#each stats.qtypes || [] as r}
          <div class="toprow"><span class="small grow">{QTYPE[r.name] || `Typ ${r.name}`}</span><span class="share"><span style="width:{pct(r.count, stats.total)}%"></span></span><span class="tiny muted num">{pct(r.count, stats.total)} %</span></div>
        {:else}<div class="muted small" style="padding:12px 14px">Noch nichts.</div>{/each}
      </div>
    </div>
  {/snippet}
  {#snippet w_reasons()}
    <div class="card">
      <div class="card-head"><h3>Sperrgründe</h3></div>
      <div class="toplist">
        {#each stats.reasons || [] as r}
          <div class="toprow"><span class="small ellipsis grow" title={r.name}>{r.name || 'unbekannt'}</span><span class="tiny muted">{fmtNum(r.count)}</span></div>
        {:else}<div class="muted small" style="padding:12px 14px">Nichts gesperrt.</div>{/each}
      </div>
    </div>
  {/snippet}
  {#snippet w_via()}
    <div class="card">
      <div class="card-head"><h3>Weg der Anfragen <Info title="Weg" text="Direkt = über die DNS-Server des Panels (bzw. Unbound). Gruppe = Ziel-Regel: Der Name wurde über die Ausgangsgruppe aufgelöst." /></h3></div>
      <div class="toplist">
        {#each stats.via || [] as r}
          <div class="toprow"><span class="small ellipsis grow">{r.peer_id ? `Gruppe „${groupById[r.peer_id]?.name || r.peer_id}“` : 'direkt'}</span><span class="share"><span style="width:{pct(r.count, stats.total)}%"></span></span><span class="tiny muted num">{pct(r.count, stats.total)} %</span></div>
        {:else}<div class="muted small" style="padding:12px 14px">Noch nichts.</div>{/each}
      </div>
    </div>
  {/snippet}
  {#snippet w_upstreams()}
    {@const ups = stats.upstreams || []}
    {@const all = ups.reduce((a, x) => a + x.count, 0)}
    {@const paused = (d.upstreams || []).filter((u) => u.paused)}
    <div class="card">
      <div class="card-head">
        <h3>DNS-Server <Info title="DNS-Server im Zeitraum" text="Welcher DNS-Server die nicht zwischengespeicherten Anfragen beantwortet hat (aus dem Protokoll), mit mittlerer Antwortzeit. Gesperrte und gespeicherte Antworten fragen keinen Server. Fällt ein Server zu oft aus, pausiert er: Er wird dann nur noch als letzter gefragt, im Hintergrund nachgemessen und kehrt von selbst zurück." /></h3>
        <button class="btn sm" onclick={() => go('/dns/settings')}><Icon name="settings" size={14} /> Einstellen</button>
      </div>
      {#if paused.length}
        <div style="padding:0 14px 10px">
          <div class="notice warn small"><Icon name="pause" size={15} /><span>{paused.map((u) => srvName(u.server) + (u.via ? ` (über „${u.via}“)` : '')).join(', ')} {paused.length === 1 ? 'fällt' : 'fallen'} gerade zu oft aus und {paused.length === 1 ? 'pausiert' : 'pausieren'}.</span></div>
        </div>
      {/if}
      <div class="toplist">
        {#each allRows.ups ? ups : ups.slice(0, 8) as r}
          <div class="toprow rank" style="--p:{pct(r.count, ups[0].count)}%" title={r.name}>
            <span class="small ellipsis grow">{srvName(r.name)}{#if srvName(r.name) !== srvHost(r.name)}&nbsp;<span class="mono tiny muted">{srvHost(r.name)}</span>{/if}</span>
            <span class="small num2">{pct(r.count, all)} %</span>
            <span class="tiny num3 {r.ms > 300 ? 'warn-t' : 'muted'}">{fmtNum(r.ms || 0)} ms</span>
          </div>
        {:else}<div class="muted small" style="padding:12px 14px">Noch nichts protokolliert.</div>{/each}
        {@render more('ups', ups.length)}
      </div>
    </div>
  {/snippet}
  {#snippet w_nx()}
    <div class="card">
      <div class="card-head"><h3>Namen ohne Antwort <Info title="NXDOMAIN" text="Häufig gefragte Namen, die es nicht gibt – oft Geräte, die nach abgeschalteten Diensten suchen, oder Tippfehler in eigenen Regeln." /></h3></div>
      <div class="toplist">
        {#each stats.top_nx || [] as r}
          <div class="toprow"><span class="mono tiny ellipsis grow" title={r.name}>{r.name}</span><span class="tiny muted">{fmtNum(r.count)}</span></div>
        {:else}<div class="muted small" style="padding:12px 14px">Keine.</div>{/each}
      </div>
    </div>
  {/snippet}
  {#snippet w_blockedby()}
    <div class="card">
      <div class="card-head"><h3>Meiste Sperren je Gerät</h3></div>
      <div class="toplist">
        {#each stats.blocked_by || [] as r}
          <button class="toprow linkrow" onclick={() => {
            filter = { q: '', peer: r.peer_id, action: 'blocked' };
            go('/dns/log');
          }}><span class="small ellipsis grow">{peerLabel(r.peer_id)}</span><span class="tiny bad-text">{fmtNum(r.count)}</span></button>
        {:else}<div class="muted small" style="padding:12px 14px">Nichts gesperrt.</div>{/each}
      </div>
    </div>
  {/snippet}
  {#snippet w_check()}
  <div class="card card-pad">
    <div style="margin-bottom:8px"><strong class="small">Domain prüfen</strong> <Info title="Domain prüfen" text="Zeigt, was der Panel-DNS für ein Gerät mit einem Namen machen würde – ohne ihn aufzulösen: Profil, Sperre oder Freigabe und den Weg." /></div>
    <div class="row wrap" style="gap:8px">
      <Picker items={peerPick} bind:value={check.peer} placeholder="Gerät suchen …" width="300px" />
      <input class="input mono grow" style="min-width:200px" placeholder="werbung.de" bind:value={check.name} onkeydown={(e) => e.key === 'Enter' && runCheck()} />
      <button class="btn" onclick={runCheck} disabled={!Number(check.peer) || !check.name}><Icon name="search" size={15} /> Prüfen</button>
    </div>
    {#if checkRes}
      <div class="notice {checkRes.action === 'blocked' ? 'bad' : checkRes.action === 'rewritten' ? '' : 'okn'} small" style="margin-top:10px">
        <Icon name={ACTION[checkRes.action]?.[1] || 'info'} size={16} />
        <span>
          <strong>{checkRes.action === 'blocked' ? 'Gesperrt' : checkRes.action === 'rewritten' ? 'Eigene Antwort' : 'Wird aufgelöst'}</strong>
          {#if checkRes.detail}&nbsp;– {checkRes.detail}{/if}
          {#if checkRes.device}
            {#if checkRes.action === 'ok'}&nbsp;· Weg: {checkRes.via ? `Ausgangsgruppe „${groupById[checkRes.via]?.name || checkRes.via}“` : 'direkt über den Server'}{/if}
            <br /><span class="muted">Profil: {checkRes.profile || 'keins (nichts gefiltert)'} · verschlüsseltes DNS {checkRes.doh ? 'gesperrt' : 'erlaubt'}</span>
          {/if}
        </span>
      </div>
    {/if}
  </div>
  {/snippet}
  <!-- „dns-start“: neue Anordnung seit v0.40 (vorher „dns“) -->
  <Board
    id="dns-start"
    widgets={[
      { id: 'requests', title: 'Anfragen', w: 3, body: w_requests, show: !!stats },
      { id: 'blocked', title: 'Gesperrt', w: 3, body: w_blocked, show: !!stats },
      { id: 'listed', title: 'Domains auf Blocklisten', w: 3, body: w_listed, show: !!stats },
      { id: 'avgms', title: 'Ø Antwortzeit', w: 3, body: w_avgms, show: !!stats },
      { id: 'chart', title: 'Verlauf der Anfragen', w: 8, body: w_chart, show: !!stats },
      { id: 'answers', title: 'Antworten', w: 4, body: w_answers, show: !!stats },
      { id: 'clients', title: 'Aktivste Geräte', w: 4, body: w_clients, show: !!stats },
      { id: 'topdomains', title: 'Häufigste Domains', w: 4, body: w_topdomains, show: !!stats },
      { id: 'topblocked', title: 'Am häufigsten gesperrt', w: 4, body: w_topblocked, show: !!stats },
      { id: 'upstreams', title: 'DNS-Server', w: 6, body: w_upstreams, show: !!stats },
      { id: 'filter', title: 'So wird gefiltert', w: 6, body: w_filter },
      { id: 'live', title: 'DNS live', w: 12, body: w_live, show: d.settings.enabled === '1' },
      { id: 'cached', title: 'Aus dem Speicher', w: 3, body: w_cached, show: !!stats },
      { id: 'domains', title: 'Verschiedene Domains', w: 3, body: w_domains, show: !!stats },
      { id: 'latency', title: 'Antwortzeit Median / 95 %', w: 3, body: w_latency, show: !!stats },
      { id: 'nxdomain', title: '„Gibt es nicht“ (NXDOMAIN)', w: 3, body: w_nxdomain, show: !!stats },
      { id: 'errors', title: 'Fehler (keine Antwort, SERVFAIL)', w: 4, body: w_errors, show: !!stats },
      { id: 'check', title: 'Domain prüfen', w: 8, body: w_check },
      { id: 'qtypes', title: 'Abfragetypen', w: 4, body: w_qtypes, show: !!stats },
      { id: 'reasons', title: 'Sperrgründe', w: 4, body: w_reasons, show: !!stats },
      { id: 'via', title: 'Weg der Anfragen', w: 4, body: w_via, show: !!stats },
      { id: 'nx', title: 'Namen ohne Antwort', w: 6, body: w_nx, show: !!stats },
      { id: 'blockedby', title: 'Meiste Sperren je Gerät', w: 6, body: w_blockedby, show: !!stats },
    ]}
  />
{:else if tab === 'log'}
  <div class="row wrap" style="gap:8px;margin-bottom:12px">
    <input class="input grow" style="min-width:180px" placeholder="Domain suchen …" bind:value={filter.q} />
    <Picker items={peerPick} bind:value={filter.peer} none="Alle Geräte" width="280px" />
    <select class="input" style="width:auto" bind:value={filter.action}>
      <option value="">Alle Ergebnisse</option>
      <option value="ok">aufgelöst</option>
      <option value="blocked">gesperrt</option>
      <option value="rewritten">eigene Antwort</option>
      <option value="error">Fehler</option>
    </select>
    <label class="switch small"><input type="checkbox" bind:checked={live} /><span class="track"></span> Live</label>
  </div>
  {#if d.settings.log_days === '0'}
    <div class="notice small"><Icon name="info" size={16} /><span>Das Protokoll ist ausgeschaltet (Einstellungen).</span></div>
  {/if}
  <div class="card table-wrap">
    <table class="table log">
      <thead><tr><th>Zeit</th><th>Gerät</th><th>Domain</th><th>Typ</th><th>Ergebnis</th><th class="right">ms</th><th></th></tr></thead>
      <tbody>
        {#each entries as en (en.id)}
          {@const a = ACTION[en.action] || ACTION.ok}
          <tr>
            <td class="nowrap tiny muted" title={new Date(en.ts * 1000).toLocaleString('de-DE')}>{clock(en.ts)}</td>
            <td class="small nowrap ellipsis devcell" title={en.client}>
              {#if en.peer_id < 0}
                <span class="mono">{en.client || '?'}</span>
                <div class="tiny muted ellipsis">{VIA[en.transport] || 'ohne VPN'}{extById[-en.peer_id]?.name ? ` · ${extById[-en.peer_id].name}` : ''}</div>
              {:else}{peerLabel(en.peer_id)}{/if}
            </td>
            <td class="mono tiny namecell" title={en.name}>{en.name}</td>
            <td class="tiny muted">{QTYPE[en.qtype] || en.qtype}</td>
            <td>
              <span class="badge {a[0]}" title={en.detail}><Icon name={a[1]} size={12} /> {a[2]}</span>
              {#if en.via}<span class="badge accent" title="über Ausgangsgruppe"><Icon name="route" size={12} /> {groupById[en.via]?.name || en.via}</span>{/if}
              {#if en.detail && en.action !== 'ok' && en.action !== 'cached'}<div class="tiny muted detail">{en.detail}</div>{/if}
            </td>
            <td class="right tiny muted nowrap" title={en.upstream ? `beantwortet von ${en.upstream}` : ''}>{en.action === 'cached' || en.action === 'blocked' ? '' : en.ms}{#if en.upstream}<div class="tiny muted">{srvName(en.upstream)}</div>{/if}</td>
            <td class="right nowrap">
              {#if en.action === 'blocked'}
                <button class="btn sm ghost" title="Freigeben" onclick={() => openQuick(en.name, true)}><Icon name="check" size={13} /></button>
              {:else}
                <button class="btn sm ghost" title="Sperren" onclick={() => openQuick(en.name, false)}><Icon name="lock" size={13} /></button>
              {/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="7" class="muted small" style="padding:20px">Keine Einträge.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if more}<div style="text-align:center;margin-top:10px"><button class="btn" onclick={() => loadLog(true)}>Ältere laden</button></div>{/if}
{:else if tab === 'smart'}
  <div class="notice small" style="margin-bottom:14px">
    <Icon name="route" size={16} />
    <span
      >SmartDNS leitet einzelne Dienste über einen Ausgang, z. B. Netflix über „USA“ – der Rest bleibt direkt. <b>VPN-Geräte</b>: wirkt wie eine Ziel-Regel.
      <b>Geräte ohne VPN</b> (Fernseher, Konsole, DoH/DoT): Der DNS antwortet mit der Adresse des Servers, der die HTTPS-Verbindung über die Ausgangsgruppe weiterreicht.</span
    >
  </div>
  {#if !groupOpts.length}
    <div class="card empty">
      <h3>Noch keine Ausgangsgruppe</h3>
      <p>SmartDNS leitet Domains über eine Ausgangsgruppe. Lege zuerst unter Routing eine Gruppe mit einem Ausgang an.</p>
      <a class="btn primary" href="#/routing/groups">Zu den Gruppen</a>
    </div>
  {:else}
    {#if sStats.some((x) => x.queries)}
      <div class="row wrap smartsum">
        <span><b>{fmtNum(sum24.q)}</b> Anfragen in 24 h</span>
        <span><b>{bytes(sum24.b)}</b> Verkehr in 24 h</span>
        {#if sum24.unused}<span class="muted">{sum24.unused} Einträge noch nie genutzt</span>{/if}
        {#if sum24.err}<span class="warn-t"><Icon name="alert" size={13} /> {sum24.err} mit Fehler beim Proxy</span>{/if}
        <span class="grow"></span>
        <button class="btn sm ghost" onclick={() => resetSmartStats(0)}><Icon name="reset" size={14} /> Alle zurücksetzen</button>
      </div>
    {/if}
    <div class="grid cols-2">
      {#each smartProfiles as p (p.id)}
        <div class="card lst" class:off={!p.enabled}>
          <div class="card-head">
            <div>
              <h3>{p.name}</h3>
              <div class="muted tiny">{p.routes.length} {p.routes.length === 1 ? 'Gruppe' : 'Gruppen'} · {fmtNum(p.routes.reduce((n, r) => n + r.domains.length, 0))} Domains</div>
            </div>
            {#if !p.enabled}<span class="badge">aus</span>{/if}
          </div>
          <div class="card-pad stack" style="gap:10px">
            <div class="row wrap" style="gap:6px">
              {#each p.assign as a}
                {@const [ic, label, proto] = smartLabel(a)}
                <span class="badge">{#if proto}<ProtoLogo id={proto} size={13} />{:else}<Icon name={ic} size={12} />{/if} {label}</span>
              {:else}
                <span class="muted small">Noch keinem Gerät zugeordnet – wirkt nicht</span>
              {/each}
            </div>
            {#each p.routes as r}
              {@const g = groupById[r.group]}
              <div class="smartline">
                <span class="badge accent"><Icon name="route" size={12} /> {g?.name || `Gruppe #${r.group}`}</span>
                {#if g && !g.enabled}<span class="badge warn">Gruppe deaktiviert</span>{/if}
                <span class="mono tiny muted ellipsis grow" title={r.domains.join(', ')}>{r.domains.slice(0, 4).join(', ')}{r.domains.length > 4 ? ` +${r.domains.length - 4}` : ''}</span>
              </div>
            {/each}
          </div>
          {#if statById[p.id]}
            {@const st = statById[p.id]}
            <button class="statstrip" onclick={() => ((statID = p.id), (statOpen = true))} title="Statistik öffnen">
              <svg viewBox="0 0 120 26" preserveAspectRatio="none" aria-hidden="true"><path d={sparkPath(spark(st.hours, 48))} /></svg>
              <span class="nums">
                <span><b>{fmtNum(st.q24)}</b> Anfragen · <b>{fmtNum(st.devices24)}</b> {st.devices24 === 1 ? 'Gerät' : 'Geräte'} · <b>{bytes(st.bytes24)}</b> <span class="muted">in 24 h</span></span>
                <span class="tiny muted">{st.last ? `zuletzt ${ago(st.last)}` : 'noch nie gegriffen'}{st.domains[0]?.q ? ` · meist ${st.domains[0].domain}` : ''}</span>
              </span>
              <Icon name="chart" size={15} />
            </button>
          {/if}
          <div class="actions">
            <button class="btn sm" onclick={() => openSmart(p)}><Icon name="edit" size={15} /> Bearbeiten</button>
            <button class="btn sm ghost" onclick={() => ((statID = p.id), (statOpen = true))}><Icon name="chart" size={15} /> Statistik</button>
            <button class="btn sm ghost" onclick={() => toggleSmart(p)}><Icon name="power" size={15} /> {p.enabled ? 'Deaktivieren' : 'Aktivieren'}</button>
            <span class="grow"></span>
            <button class="btn sm icon ghost danger" title="Löschen" onclick={() => removeSmart(p)}><Icon name="trash" size={15} /></button>
          </div>
        </div>
      {/each}
    </div>
    {#if loaded && !smartProfiles.length}
      <div class="card empty">
        <h3>Noch kein SmartDNS-Profil</h3>
        <p>Lege z. B. ein Profil „Streaming“ an: Netflix, Disney+ &amp; Co. über eine Ausgangsgruppe – für alle Geräte oder nur für ausgewählte.</p>
        <button class="btn primary" onclick={() => openSmart()}>Profil anlegen</button>
      </div>
    {/if}
    <div class="row infoline"><Info title="Was gilt für ein Gerät?" text="Alle passenden SmartDNS-Profile wirken zusammen. Steht dieselbe Domain in mehreren, gilt die genauere Zuordnung: Gerät vor Nutzer vor Server vor „Alle VPN-Geräte“ bzw. „Alle Geräte ohne VPN“ vor „Alle Geräte“; auf derselben Ebene das ältere Profil." label="Was gilt für ein Gerät?" /></div>
  {/if}

  <div class="card" style="margin-top:14px">
    <div class="card-head">
      <h2>
        <Icon name="laptop" size={16} /> Weiterleitung für Geräte ohne VPN
        <Info title="SmartDNS-Proxy" text="Für SmartDNS-Domains antwortet der Panel-DNS Geräten ohne VPN mit der Adresse des Servers. nginx reicht diese HTTPS-Verbindungen (Port 443) an den Proxy, der sie über die Ausgangsgruppe weiterleitet. Zahlen seit dem Start des Dienstes." />
      </h2>
      <span class="badge {smartState.running ? 'ok' : ''}">{smartState.running ? 'läuft' : d.dry_run ? 'Testmodus' : 'aus'}</span>
    </div>
    <div class="card-pad stack" style="gap:8px">
      <div class="small muted">
        {fmtNum(smartState.domains || 0)} Domains · {fmtNum(smartState.total || 0)} Verbindungen ({fmtNum(smartState.active || 0)} offen) · {bytes(smartState.bytes || 0)}{smartState.denied ? ` · ${fmtNum(smartState.denied)} abgewiesen` : ''} · Antwortadresse {smartState.target4 || '–'}{smartState.target6 ? `, ${smartState.target6}` : ''}
      </div>
      {#if smartState.domains && !smartState.target4}<div class="notice warn small"><Icon name="alert" size={16} /><span>Die öffentliche IPv4 des Servers ist unbekannt (Einstellung „Server-Adresse“) – SmartDNS antwortet Geräten ohne VPN dann mit den echten Adressen.</span></div>{/if}
      <div class="row" style="gap:6px">
        <label class="switch small"><input type="checkbox" checked={d.settings.smart_grant !== '0'} onchange={(ev) => setSmartGrant(ev.currentTarget.checked)} /><span class="track"></span> Proxy-Freigabe über SmartDNS-Antworten</label>
        <Info title="Proxy-Freigabe über SmartDNS-Antworten" text="Bekommt eine Adresse per SmartDNS (auch über DoH/DoT mit Kennung) die Serveradresse für einen Namen, darf sie den Proxy für genau diesen Namen 30 Minuten nutzen – jede neue Antwort verlängert das, bei IPv6 gilt es für das ganze /64-Netz. Aus: Nur freigegebene Adressen und VPN-Geräte dürfen den Proxy nutzen; Geräte, die nur über DoH/DoT mit Kennung kommen, laden SmartDNS-Seiten dann nicht mehr." />
      </div>
      {#if d.settings.public !== '1' && d.settings.tls !== '1'}<div class="tiny muted">Für Geräte ohne VPN wirkt SmartDNS erst, wenn unter <a href="#/dns/external">Ohne VPN</a> „DNS von außen“ oder DoH/DoT an ist. VPN-Geräte nutzen es ohnehin über die Ziel-Regeln.</div>{/if}
      {#each (smartState.hits || []).slice(0, 15) as h}
        <div class="row small" style="gap:8px">
          <span class="mono tiny grow ellipsis">{h.domain}</span>
          {#if groupById[h.group]}<span class="badge accent tiny">{groupById[h.group].name}</span>{/if}
          <span class="tiny muted nowrap">{fmtNum(h.conns)}× · {bytes(h.bytes)} · {when(h.last)}</span>
          {#if h.err}<span class="tiny warn-t ellipsis" style="max-width:260px" title={h.err}>{h.err}</span>{/if}
        </div>
      {:else}
        <div class="tiny muted">Noch keine Verbindungen über den Proxy.</div>
      {/each}
      {#if smartState.denials?.length}
        <details class="small">
          <summary class="warn-t">Zuletzt abgewiesen ({smartState.denials.length}) – warum lädt eine Seite nicht?</summary>
          {#each smartState.denials as dn}
            <div class="row small" style="gap:8px;margin-top:4px">
              <span class="mono tiny nowrap">{dn.addr}</span>
              <span class="mono tiny ellipsis" style="max-width:200px">{dn.sni || '–'}</span>
              <span class="tiny muted grow">{dn.reason}</span>
              <span class="tiny muted nowrap">{when(dn.time)}</span>
            </div>
          {/each}
        </details>
      {/if}
    </div>
  </div>
  <Modal bind:open={statOpen} title={statCur ? `Statistik: ${statCur.name}` : 'Statistik'} subtitle={statCur ? `seit ${new Date(statCur.since * 1000).toLocaleDateString('de-DE')} · live, alle ${SMART_LIVE} Sekunden${smartAt ? ` · Stand ${new Date(smartAt).toLocaleTimeString('de-DE')}` : ''}` : ''} width={860}>
    {#if statCur}<SmartStats s={statCur} {groupById} onreset={() => resetSmartStats(statCur.id)} />{/if}
  </Modal>
{:else if tab === 'external'}
  <DNSExternal onchange={load} />
{:else if tab === 'profiles'}
  <div class="grid cols-2">
    {#each d.profiles as p}
      <div class="card lst" class:off={!p.enabled}>
        <div class="card-head">
          <div>
            <h3>{p.name}</h3>
            <div class="muted tiny">{p.lists.length} {p.lists.length === 1 ? 'Liste' : 'Listen'} · {ruleCount(p.rules)} eigene Regeln{#if p.nxdomain}&nbsp;· Antwort „gibt es nicht“{/if}</div>
          </div>
          {#if p.block_doh}<span class="badge accent" title="Verschlüsseltes DNS (DoH/DoT) der Geräte wird gesperrt"><Icon name="lock" size={12} /> DoH gesperrt</span>{/if}
        </div>
        <div class="card-pad stack" style="gap:10px">
          {#if p.error}<div class="notice bad small"><Icon name="alert" size={16} /><span>{p.error}</span></div>{/if}
          <div class="row wrap" style="gap:6px">
            {#each p.assign as a}
              {@const [ic, label] = assignLabel(a)}
              <span class="badge"><Icon name={ic} size={12} /> {label}</span>
            {:else}
              <span class="muted small">Noch keinem Gerät zugeordnet</span>
            {/each}
          </div>
          <div class="row wrap" style="gap:6px">
            {#each p.lists as id}
              {@const l = d.lists.find((x) => x.id === id)}
              {#if l}<span class="badge {l.mode === 'allow' ? 'ok' : 'bad'}"><Icon name={l.mode === 'allow' ? 'check' : 'filter'} size={12} /> {l.name}</span>{/if}
            {/each}
          </div>
        </div>
        <div class="actions">
          <button class="btn sm" onclick={() => openProfile(p)}><Icon name="edit" size={15} /> Bearbeiten</button>
          <button class="btn sm ghost" onclick={() => toggleProfile(p)}><Icon name="power" size={15} /> {p.enabled ? 'Deaktivieren' : 'Aktivieren'}</button>
          <span class="grow"></span>
          <button class="btn sm icon ghost danger" title="Löschen" onclick={() => removeProfile(p)}><Icon name="trash" size={15} /></button>
        </div>
      </div>
    {/each}
  </div>
  {#if loaded && !d.profiles.length}
    <div class="card empty">
      <h3>Noch kein Filterprofil</h3>
      <p>Ohne Profil löst der Panel-DNS nur auf und protokolliert. Lege ein Profil „Standard“ für alle Geräte an und wähle Blocklisten dazu.</p>
      <button class="btn primary" onclick={() => openProfile()}>Profil anlegen</button>
    </div>
  {/if}
  <div class="row infoline"><Info title="Welches Profil gilt?" text="Für jedes Gerät gilt genau ein Profil: das am Gerät, sonst das des Nutzers, sonst das des Servers, sonst das für alle Geräte. Gelten auf einer Ebene mehrere, gewinnt das ältere." label="Welches Profil gilt?" /></div>
{:else if tab === 'lists'}
  <div class="card gsearch">
    <div class="card-pad stack" style="gap:8px">
      <div class="row wrap" style="gap:10px">
        <strong class="small">In allen Listen suchen</strong>
        <Info title="Suche über alle Listen"><p>Findet Domains in allen angelegten Listen (eigene Einträge und Online-Listen). Bei einem vollständigen Namen wie <code>ads.beispiel.de</code> zeigt die Suche auch, wenn eine Liste ihn über einen übergeordneten Namen (<code>beispiel.de</code>) sperrt.</p><p>„Öffnen“ zeigt die Treffer der Liste – dort kannst du Domains herausnehmen, wieder aufnehmen oder ergänzen.</p></Info>
        <span class="grow"></span>
        <SearchInput bind:value={gq} placeholder="Domain, z. B. doubleclick.net" width="320px" />
      </div>
      {#if gq.trim().length >= 2}
        {#if gres && !gres.length}
          <div class="muted small">{gbusy ? 'Sucht …' : `In keiner Liste – „${gq.trim()}“ wird von den Listen nicht gesperrt.`}</div>
        {/if}
        {#each gres || [] as h (h.id)}
          <div class="ghit">
            <span class="badge {h.mode === 'allow' ? 'ok' : 'bad'}" title={h.mode === 'allow' ? 'Freigaben' : 'Sperren'}><Icon name={h.mode === 'allow' ? 'check' : 'lock'} size={12} /></span>
            <div class="grow" style="min-width:0">
              <div class="small"><b>{h.name}</b>{#if !h.enabled}&nbsp;<span class="badge muted">aus</span>{/if} <span class="muted">· {fmtNum(h.matched)} {h.matched === 1 ? 'Treffer' : 'Treffer'}</span></div>
              {#if h.via}<div class="tiny {h.mode === 'allow' ? 'ok-text' : 'bad-text'}">{h.mode === 'allow' ? 'Gibt' : 'Sperrt'} „{gq.trim()}“{h.via !== gq.trim().toLowerCase() ? ` über „${h.via}“` : ''}</div>{/if}
              <div class="gitems">{#each h.items as it}<span class="mono tiny" class:strike={it.src === 'excluded'}>{it.d}</span>{/each}{#if h.matched > h.items.length}<span class="tiny muted">…</span>{/if}</div>
            </div>
            <button class="btn sm" onclick={() => browse(listById[h.id] || { id: h.id, name: h.name, mode: h.mode }, h.matched ? gq.trim() : h.via)}><Icon name="search" size={14} /> Öffnen</button>
          </div>
        {/each}
      {/if}
    </div>
  </div>
  <div class="grid cols-2">
    {#each d.lists as l}
      <div class="card lst" class:off={!l.enabled}>
        <div class="card-head">
          <div>
            <h3>{l.name}</h3>
            <div class="muted tiny">{fmtNum(l.total)} Domains{#if l.url && l.entries.length}&nbsp;({fmtNum(l.entries.length)} eigene){/if}{#if l.excluded}&nbsp;· {fmtNum(l.excluded)} herausgenommen{/if}</div>
          </div>
          <span class="badge {l.mode === 'allow' ? 'ok' : 'bad'}"><Icon name={l.mode === 'allow' ? 'check' : 'lock'} size={13} /> {l.mode === 'allow' ? 'Freigaben' : 'Sperren'}</span>
        </div>
        <div class="card-pad stack" style="gap:8px">
          {#if l.url}
            <div class="row" style="gap:6px"><Icon name="globe" size={14} /><span class="mono tiny url" title={l.url}>{l.url}</span></div>
            <div class="tiny" class:bad-text={l.status?.error}>
              {#if l.status?.error}
                <Icon name="alert" size={12} /> {l.status.error}{#if l.status.at}&nbsp;– Stand von {when(l.status.at)} bleibt aktiv{/if}
              {:else if l.status?.at}
                <span class="muted">Geladen {when(l.status.at)} · {fmtNum(l.status.count)} Domains{l.status.skipped ? ` · ${fmtNum(l.status.skipped)} Zeilen übersprungen` : ''} · {refreshText(l.refresh)}</span>
              {:else}
                <span class="muted">Wird geladen …</span>
              {/if}
            </div>
          {/if}
          {#if l.used_by.length}
            <div class="tiny muted">In {l.used_by.join(', ')}</div>
          {:else}
            <div class="tiny warn-t row" style="gap:6px"><Icon name="alert" size={12} /> In keinem Filterprofil – wirkt nicht <button class="btn sm ghost" onclick={() => openList(l)}>Profil wählen</button></div>
          {/if}
        </div>
        <div class="actions">
          <button class="btn sm" onclick={() => browse(l)} title="Domains der Liste durchsuchen, herausnehmen oder ergänzen"><Icon name="search" size={15} /> Durchsuchen</button>
          <button class="btn sm ghost" onclick={() => openList(l)}><Icon name="edit" size={15} /> Bearbeiten</button>
          <button class="btn sm ghost" onclick={() => toggleDNSList(l)}><Icon name="power" size={15} /> {l.enabled ? 'Deaktivieren' : 'Aktivieren'}</button>
          {#if l.url}<button class="btn sm ghost" onclick={() => refreshList(l)} disabled={busy === l.id}><Icon name="refresh" size={15} /> {busy === l.id ? 'Lädt …' : 'Neu laden'}</button>{/if}
          <span class="grow"></span>
          <button class="btn sm icon ghost danger" title="Löschen" onclick={() => removeList(l)}><Icon name="trash" size={15} /></button>
        </div>
      </div>
    {/each}
  </div>
  <div class="card" style="margin-top:16px">
    <div class="card-head"><h3>Bekannte Listen <Info title="Blocklisten">
      <p>Listen lädt der Server regelmäßig neu – Hosts-Dateien, Adblock-Listen („||domain^“, Ausnahmen „@@“) oder eine Domain pro Zeile.</p>
      <p>Eine Domain sperrt auch alle Unterdomains. Schlägt ein Abruf fehl, bleibt der letzte Stand aktiv.</p>
      <p>Damit eine Liste wirkt, muss sie in einem Filterprofil gewählt sein.</p>
    </Info></h3></div>
    <div class="toplist">
      {#each d.presets as pr, i}
        <div class="toprow">
          <div class="grow">
            <div class="small strong">{pr.name}</div>
            <div class="tiny muted">{pr.note}</div>
          </div>
          {#if usedPresets.has(pr.url)}
            {@const own = d.lists.find((l) => l.url === pr.url)}
            <button class="btn sm ghost" onclick={() => browse(own)} title="Angelegte Liste durchsuchen und anpassen"><Icon name="search" size={14} /> Durchsuchen</button>
            <span class="badge ok"><Icon name="check" size={12} /> hinzugefügt</span>
          {:else}
            <button class="btn sm ghost" onclick={() => preview({ ...pr, index: i })} title="Inhalt ansehen, bevor du die Liste hinzufügst"><Icon name="eye" size={14} /> Ansehen</button>
            <button class="btn sm" onclick={() => openList(null, pr)}><Icon name="plus" size={14} /> Hinzufügen</button>
          {/if}
        </div>
      {/each}
    </div>
  </div>
{:else if tab === 'settings' && sf}
  <div class="card card-pad stack" style="max-width:760px">
    <div class="row" style="gap:6px">
      <label class="switch"><input type="checkbox" bind:checked={sf.enabled} /><span class="track"></span> Panel-DNS für WireGuard- und OpenVPN-Geräte</label>
      <Info title="Panel-DNS">
        <p>DNS-Anfragen dieser Geräte gehen an das Panel – egal, welchen DNS-Server das Gerät eingetragen hat. Configs mit DNS „auto“ (Vorgabe) nennen die Tunneladresse des Servers.</p>
        <p>Bei bestehenden Geräten mit eigenem DNS-Eintrag (z. B. 1.1.1.1) schalten Browser gern auf verschlüsseltes DNS um – dann die Config neu herunterladen bzw. den DNS des Servers auf „auto“ stellen.</p>
      </Info>
    </div>
    <div class="field">
      <span class="label"
        >Auflösung <Info title="Wer löst die Namen auf?" wide>
          <p><b>Öffentliche DNS-Server</b> (z. B. Cloudflare, Quad9): schnell, weil sie fast alles schon im Speicher haben – der Anbieter sieht aber alle Namen, die der Server nachfragt.</p>
          <p><b>Unbound</b> läuft auf dem Server selbst und fragt die zuständigen Nameserver direkt (rekursiv, mit DNSSEC-Prüfung). Kein Anbieter sieht die Anfragen gesammelt; der erste Abruf eines Namens dauert etwas länger, danach antwortet der Speicher. Die DNS-Server unten springen ein, falls Unbound nicht antwortet.</p>
          <p><b>Geräte mit Ausgangsgruppe</b> (ganzer Verkehr oder Ziel-Regel) bekommen mit Unbound je Gruppe eine eigene Instanz. Sie fragt die Nameserver <b>über den Ausgang der Gruppe</b> – so passen die Antworten zum Land des Ausgangs, und kein DNS verlässt den Server direkt. Ein Kill-Switch verwirft alles, was nicht über den Ausgang ginge. Antwortet die Instanz nicht, springen die DNS-Server der Gruppe ein (ebenfalls über den Ausgang).</p>
        </Info></span
      >
      <div class="segmented">
        <button class:active={sf.resolver === 'upstream'} onclick={() => (sf.resolver = 'upstream')}>Öffentliche DNS-Server</button>
        <button class:active={sf.resolver === 'unbound'} onclick={() => (sf.resolver = 'unbound')}>Unbound (selbst auflösen)</button>
      </div>
      {#if sf.resolver === 'unbound' && !d.unbound_installed}
        <div class="notice warn small" style="margin-top:6px"><Icon name="alert" size={16} /><span>Unbound ist auf dem Server nicht installiert. Das Setup-Script installiert das Paket „unbound“ – bis dahin fragt das Panel die DNS-Server unten.</span></div>
      {:else if sf.resolver === 'unbound' && d.unbound?.on && !d.unbound.ok}
        <div class="notice bad small" style="margin-top:6px"><Icon name="alert" size={16} /><span><b>Unbound ausgefallen.</b> {d.unbound.why}</span></div>
      {:else if sf.resolver === 'unbound' && d.unbound?.on && d.unbound.ok && !d.dry_run}
        <div class="tiny ok-text" style="margin-top:6px">Unbound antwortet{d.unbound.ms ? ` (${d.unbound.ms} ms)` : ''}.</div>
      {/if}
      {#if sf.resolver === 'unbound' && d.unbound?.groups?.length}
        <div class="ubg">
          <div class="tiny muted">Unbound je Ausgangsgruppe (Anfragen laufen über den Ausgang):</div>
          {#each d.unbound.groups as g}
            <div class="row small" style="gap:6px" title={g.addr}>
              {#if g.ok}<Icon name="check" size={13} /><span>{g.name}</span><span class="tiny muted">{g.ms ? `${g.ms} ms` : ''}</span>
              {:else}<Icon name="alert" size={13} /><span class="bad-text">{g.name}:</span><span class="tiny">{g.why}</span>{/if}
            </div>
          {/each}
        </div>
      {/if}
    </div>
    <div class="field">
      <label for="dns-up">{sf.resolver === 'unbound' ? 'Ersatz-DNS-Server (falls Unbound nicht antwortet)' : 'DNS-Server für die Auflösung'} <Info title="DNS-Server" text="Fragt das Panel für Namen ohne Ziel-Regel. Für Ziel-Regeln gelten die DNS-Server der Ausgangsgruppe. Die automatische Wahl (unten) kann diese Liste selbst anpassen." /></label>
      <input id="dns-up" class="input mono" bind:value={sf.upstream} placeholder="1.1.1.1, 9.9.9.9" />
    </div>
    <div class="field">
      <label for="dns-days">Protokoll aufbewahren <Info title="Protokoll" text="Jede Anfrage mit Gerät, Domain und Ergebnis. Ältere Einträge löscht der Server stündlich." /></label>
      <select id="dns-days" class="input" style="width:auto" bind:value={sf.log_days}>
        <option value={0}>nicht protokollieren</option>
        {#each [1, 3, 7, 14, 30, 90] as n}<option value={n}>{n} {n === 1 ? 'Tag' : 'Tage'}</option>{/each}
        {#if ![0, 1, 3, 7, 14, 30, 90].includes(Number(sf.log_days))}<option value={sf.log_days}>{sf.log_days} Tage</option>{/if}
      </select>
    </div>
    <div class="field">
      <span class="label"
        >Verteilung auf die DNS-Server <Info title="Verteilung" wide>
          <ul>{#each STRATEGY as [, l, t]}<li><b>{l}:</b> {t}</li>{/each}</ul>
          <p>Gilt auch für die DNS-Server der Ausgangsgruppen.</p>
          <p>Fällt ein Server zu oft aus, pausiert er bei jeder Verteilung und kommt nur noch als letzter dran. Nachgemessen wird im Hintergrund, darauf wartet kein Gerät.</p>
        </Info></span
      >
      <div class="segmented">
        {#each STRATEGY as [k, l, t]}<button class:active={sf.strategy === k} title={t} onclick={() => (sf.strategy = k)}>{l}</button>{/each}
      </div>
      {#if d.upstreams?.length}
        <div class="tiny muted" style="margin-top:6px">
          Gemessen seit dem Start:
          {#each d.upstreams as u, i}{i ? ' · ' : ' '}<span class="mono">{srvName(u.server)}</span>{u.via ? ` (über „${u.via}“)` : ''} {u.ms} ms{u.fail ? ` (${u.fail} Ausfälle)` : ''}{/each}
        </div>
      {/if}
    </div>
    <h4 class="sub-h">Zwischenspeicher</h4>
    <div class="grid cols-3">
      <div class="field">
        <label for="dns-cs">Größe <Info title="Größe" text="So viele Antworten merkt sich das Panel (eine Antwort ≈ 0,2–0,5 KB Arbeitsspeicher). 0 = aus – jede Anfrage geht an die DNS-Server." /></label>
        <select id="dns-cs" class="input" bind:value={sf.cache_size}>
          {#each CACHES as [v, l]}<option value={v}>{l}</option>{/each}
          {#if !CACHES.some((c) => c[0] === Number(sf.cache_size))}<option value={sf.cache_size}>{sf.cache_size} Antworten</option>{/if}
        </select>
      </div>
      <div class="field">
        <label for="dns-tmin">Mindestens merken <Info title="Mindestdauer" text="Manche Dienste geben sehr kurze Gültigkeiten an (z. B. 20 s). Eine Mindestdauer spart Anfragen, kann bei Umzügen aber kurz veraltete Adressen liefern." /></label>
        <select id="dns-tmin" class="input" bind:value={sf.ttl_min} disabled={!Number(sf.cache_size)}>
          {#each TTLS.slice(0, 6) as [v, l]}<option value={v}>{l}</option>{/each}
          {#if !TTLS.some((t) => t[0] === Number(sf.ttl_min))}<option value={sf.ttl_min}>{sf.ttl_min} s</option>{/if}
        </select>
      </div>
      <div class="field">
        <label for="dns-tmax">Höchstens merken <Info title="Höchstdauer" text="Auch wenn ein Server längere Gültigkeiten angibt, fragt das Panel spätestens nach dieser Zeit neu." /></label>
        <select id="dns-tmax" class="input" bind:value={sf.ttl_max} disabled={!Number(sf.cache_size)}>
          {#each TTLS.slice(2) as [v, l]}<option value={v}>{l}</option>{/each}
          {#if !TTLS.some((t) => t[0] === Number(sf.ttl_max))}<option value={sf.ttl_max}>{sf.ttl_max} s</option>{/if}
        </select>
      </div>
    </div>
    <div class="field">
      <label for="dns-nc">Nie zwischenspeichern <Info title="Ohne Zwischenspeicher" text="Diese Domains (mit Unterdomains) fragt das Panel jedes Mal neu – z. B. DynDNS-Namen oder Lastverteiler. Eine pro Zeile." /></label>
      <textarea id="dns-nc" class="input mono" rows="3" bind:value={sf.nocache} placeholder="meinname.ddns.net"></textarea>
    </div>
    <div><button class="btn primary" onclick={saveSettings}>Speichern</button></div>
  </div>

  <div class="card" style="max-width:760px;margin-top:14px">
    <div class="card-head">
      <h3>
        DNS-Speedtest
        <Info title="DNS-Speedtest" wide>
          <p>Misst vom Server aus (nicht über Ausgangsgruppen) die eingestellten und bekannte öffentliche DNS-Server:</p>
          <ul>
            <li><b>Bekannte Namen:</b> Median über 24 Anfragen nach beliebten Domains – meist aus dem Speicher des Anbieters, also vor allem die Wegzeit.</li>
            <li><b>Neue Namen:</b> zufällige Unterdomains, die der Anbieter erst selbst nachfragen muss.</li>
          </ul>
          <p>Das Panel speichert Antworten selbst zwischen – nach dem ersten Abruf zählt vor allem, wie schnell und zuverlässig neue Namen kommen.</p>
          <p><b>Unbound</b> (eigener rekursiver Resolver) fragt ohne Anbieter direkt die zuständigen Server: mehr Privatsphäre, aber der erste Abruf eines Namens dauert länger. Läuft Unbound z. B. auf 127.0.0.1:5335, rechts als weiteren Server eintragen, testen und oben als DNS-Server übernehmen.</p>
        </Info>
      </h3>
      <button class="btn" onclick={runSpeed} disabled={speedBusy}><Icon name="gauge" size={15} /> {speedBusy ? 'Misst … (bis ~20 s)' : 'Testen'}</button>
    </div>
    <div class="card-pad stack" style="gap:8px;padding-top:0">
      <div class="small"><strong>Getestete Server</strong> <span class="muted">({cands.length}{d.settings.candidates_custom ? ', eigene Liste' : ', eingebaute Liste'})</span> <Info title="Liste" text="Diese Server misst der Speedtest und aus ihnen wählt die Automatik. Die eingestellten DNS-Server und Unbound (falls installiert) werden immer mitgemessen." /></div>
      <div class="cands">
        {#each cands as c (c.addr)}
          <span class="chip" title={c.addr}>{c.name}{#if c.name !== c.addr}&nbsp;<span class="mono tiny muted">{c.addr}</span>{/if}<button type="button" title="Aus der Liste entfernen" onclick={() => dropCand(c.addr)} disabled={cands.length < 2}><Icon name="x" size={12} /></button></span>
        {/each}
      </div>
      <div class="row wrap" style="gap:8px">
        <input class="input mono" style="width:180px" bind:value={newCand.addr} placeholder="IP, z. B. 9.9.9.10" onkeydown={(e) => e.key === 'Enter' && addCand()} />
        <input class="input" style="width:180px" bind:value={newCand.name} placeholder="Name (optional)" onkeydown={(e) => e.key === 'Enter' && addCand()} />
        <button class="btn sm" onclick={addCand} disabled={!newCand.addr.trim()}><Icon name="plus" size={14} /> Hinzufügen</button>
        {#if d.settings.candidates_custom}<button class="btn sm ghost" onclick={resetCands}>Eingebaute Liste</button>{/if}
      </div>
    </div>
    {#if speed}
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>Server</th><th class="right">Bekannte Namen</th><th class="right">Neue Namen</th><th class="right">Antworten</th><th></th></tr></thead>
          <tbody>
            {#each speed as x, i}
              <tr class:best={i < 2 && x.ok}>
                <td>
                  <span class="strong">{x.name}</span> <span class="mono tiny muted">{x.addr}</span>
                  {#if x.current}<span class="badge accent">eingestellt</span>{/if}
                  {#if x.note}<div class="tiny muted">{x.note}</div>{/if}
                </td>
                <td class="right">{x.ok ? `${x.median} ms` : '–'}</td>
                <td class="right">{x.ok ? `${x.uncached} ms` : '–'}</td>
                <td class="right" class:bad-text={x.ok < x.total}>{x.ok ? `${x.ok}/${x.total}` : 'keine'}</td>
                <td class="right">{#if candSet.has(x.addr) && !isLocal(x.addr)}<button class="btn sm icon ghost" title="Aus der Liste entfernen" onclick={() => dropCand(x.addr)}><Icon name="trash" size={13} /></button>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <div class="row card-pad" style="gap:8px">
        <span class="small muted grow">Oben stehen die schnellsten. „Übernehmen“ trägt sie oben als DNS-Server ein – danach speichern.</span>
        <button class="btn sm" onclick={() => useServers(2)}>Die 2 schnellsten übernehmen</button>
        <button class="btn sm" onclick={() => useServers(3)}>Die 3 schnellsten</button>
      </div>
    {:else}
      <div class="card-pad muted small" style="padding-top:0">Noch nicht gemessen.</div>
    {/if}
  </div>

  <div class="card card-pad stack" style="max-width:760px;margin-top:14px">
    <div class="row" style="gap:6px">
      <label class="switch"><input type="checkbox" bind:checked={sf.auto} /><span class="track"></span> Schnellste DNS-Server automatisch wählen</label>
      <Info title="Automatische Wahl" wide>
        <p>Der Server misst regelmäßig alle Server der Liste (wie der Speedtest) und trägt die schnellsten als DNS-Server ein.</p>
        <p>Gewechselt wird nur, wenn die neue Auswahl mindestens 15 % schneller ist oder ein eingestellter Server nicht zuverlässig antwortet – kleine Messschwankungen führen nicht zu ständigem Umschalten. Jeder Wechsel steht im Ereignisprotokoll.</p>
        <p>Mit Unbound gilt die Wahl für die Ersatz-Server.</p>
      </Info>
    </div>
    <div class="row wrap" style="gap:10px">
      <select class="input" style="width:auto" bind:value={sf.auto_hours} disabled={!sf.auto}>
        {#each HOURS as [v, l]}<option value={v}>{l} prüfen</option>{/each}
      </select>
      <select class="input" style="width:auto" bind:value={sf.auto_count} disabled={!sf.auto}>
        {#each [1, 2, 3, 4] as n}<option value={n}>die {n === 1 ? 'schnellste' : `${n} schnellsten`} übernehmen</option>{/each}
      </select>
      <button class="btn" onclick={saveSettings}>Speichern</button>
      <button class="btn ghost" onclick={autoNow} disabled={autoBusy}><Icon name="refresh" size={14} /> {autoBusy ? 'Misst …' : 'Jetzt prüfen'}</button>
    </div>
    {#if d.auto_last}
      {@const a = d.auto_last}
      <div class="notice {a.changed ? 'okn' : ''} small">
        <Icon name={a.changed ? 'check' : 'info'} size={16} />
        <span
          >Zuletzt {when(a.at)}: {a.reason}{#if a.chosen?.length}&nbsp;– {a.changed ? 'jetzt' : 'beste'}: <span class="mono">{a.chosen.join(', ')}</span>{/if}{#if a.best_ms}&nbsp;(Ø {a.best_ms} ms{a.old_ms ? `, vorher ${a.old_ms} ms` : ''}){/if}</span
        >
      </div>
    {/if}
  </div>
{/if}

<Modal open={!!quick} onclose={() => (quick = null)} title={quick?.allow ? `${quick?.name} freigeben` : `${quick?.name} sperren`} width={480}>
  {#if quick}
    {#if d.profiles.length}
      <div class="field">
        <label for="q-prof">In Filterprofil <Info title="Regel" text="Fügt die Regel „{quick.allow ? 'allow ' : ''}{quick.name}“ hinzu (gilt auch für Unterdomains)." /></label>
        <select id="q-prof" class="input" bind:value={quickProfile}>
          {#each d.profiles as p}<option value={p.id}>{p.name}</option>{/each}
        </select>
      </div>
    {:else}
      <div class="notice warn small"><Icon name="alert" size={16} /><span>Es gibt noch kein Filterprofil – bitte zuerst eins anlegen.</span></div>
    {/if}
  {/if}
  {#snippet footer()}
    <button class="btn" onclick={() => (quick = null)}>Abbrechen</button>
    <button class="btn primary" onclick={applyQuick} disabled={!d.profiles.length}>{quick?.allow ? 'Freigeben' : 'Sperren'}</button>
  {/snippet}
</Modal>

<Modal bind:open={pOpen} title={pCur ? `Profil ${pCur.name}` : 'Filterprofil anlegen'} width={720}>
  <div class="stack">
    <div class="field"><label for="p-name">Name</label><input id="p-name" class="input" bind:value={pf.name} placeholder="z. B. Standard, Kinder, Ohne Filter" /></div>
    <div class="field">
      <span class="label">Gilt für <Info title="Suche" text="Suche nach Name, Gerät, Dienst (z. B. „WireGuard“), Server oder Adresse. Mehrere Wörter grenzen ein: „martin xiaomi wire“. Für jedes Gerät gilt genau ein Profil: Gerät vor Nutzer vor Server vor „Alle Geräte“." /></span>
      <div class="row wrap" style="gap:6px;margin:4px 0 8px">
        {#each pf.assign as a}
          {@const [ic, label, proto, sub] = assignLabel(a)}
          <span class="badge" title={sub}>
            {#if proto}<ProtoLogo id={proto} size={13} />{:else}<Icon name={ic} size={12} />{/if}
            {label}{#if sub && ic === 'phone'}<span class="muted">&nbsp;· {sub}</span>{/if}
            <button class="x" title="Entfernen" onclick={() => (pf.assign = pf.assign.filter((x) => x !== a))}><Icon name="x" size={11} /></button>
          </span>
        {:else}
          <span class="muted small">Noch niemandem – unten hinzufügen</span>
        {/each}
      </div>
      <Picker items={assignPick} keep={false} placeholder="Server, Nutzer oder Gerät suchen und hinzufügen …" onpick={addAssign} />
    </div>
    <div class="field">
      <span class="label">Blocklisten</span>
      <div class="srvs">
        {#each d.lists as l}
          <label class="srv">
            <input type="checkbox" checked={pf.lists.includes(l.id)} onchange={() => toggleList(l.id)} />
            <span class="grow">{l.name}</span>
            <span class="tiny muted">{fmtNum(l.total)} · {l.mode === 'allow' ? 'Freigaben' : 'Sperren'}</span>
          </label>
        {:else}
          <span class="muted small">Noch keine Blocklisten – unter „Blocklisten“ anlegen.</span>
        {/each}
      </div>
    </div>
    <div class="field">
      <label for="p-rules">Eigene Regeln <span class="muted">({ruleCount(pf.rules)})</span> <Info title="Eigene Regeln">
        <p>Eine Regel pro Zeile:</p>
        <ul><li><code>werbung.de</code> – sperren</li><li><code>allow cdn.beispiel.de</code> – freigeben (geht vor Listen)</li><li><code>nas.home = 192.168.1.10</code> – eigene Antwort</li></ul>
        <p>Unterdomains sind immer eingeschlossen. „#“ leitet einen Kommentar ein.</p>
      </Info></label>
      <textarea id="p-rules" class="input mono" rows="8" bind:value={pf.rules} placeholder={'werbung.de              # sperren\nallow cdn.beispiel.de   # freigeben (geht vor)\nnas.home = 192.168.1.10 # eigene Antwort'}></textarea>
    </div>
    <div class="row" style="gap:6px">
      <label class="switch"><input type="checkbox" bind:checked={pf.block_doh} /><span class="track"></span> Verschlüsseltes DNS der Geräte sperren (DoH/DoT)</label>
      <Info title="Verschlüsseltes DNS" text="Browser und Android („Privates DNS“) gehen sonst am Filter vorbei. Mit fest eingestelltem eigenem Anbieter (z. B. Brave „Sicheres DNS“ = Cloudflare) lädt dann keine Seite mehr – dort „automatisch“ oder „aus“ wählen." />
    </div>
    <label class="switch"><input type="checkbox" bind:checked={pf.nxdomain} /><span class="track"></span> Gesperrte Namen mit „gibt es nicht“ beantworten (statt 0.0.0.0)</label>
    <label class="switch"><input type="checkbox" bind:checked={pf.enabled} /><span class="track"></span> Aktiv</label>
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (pOpen = false)}>Abbrechen</button>
    <button class="btn primary" onclick={saveProfile} disabled={!pf.name}>{pCur ? 'Speichern' : 'Anlegen'}</button>
  {/snippet}
</Modal>

<Modal bind:open={sOpen} title={sCur ? `SmartDNS-Profil ${sCur.name}` : 'SmartDNS-Profil anlegen'} width={720}>
  <div class="stack">
    <div class="field"><label for="s-name">Name</label><input id="s-name" class="input" bind:value={sm.name} placeholder="z. B. Streaming, USA-Dienste, Fernseher" /></div>
    <div class="field">
      <span class="label">Gilt für <Info title="Zuordnung" text="Alle Geräte, alle VPN-Geräte, alle Geräte ohne VPN – oder gezielt Server, Nutzer, einzelne Geräte (alle Protokolle) und Geräte ohne VPN. Suche nach Name, Dienst oder Server; mehrere Wörter grenzen ein." /></span>
      <div class="row wrap" style="gap:6px;margin:4px 0 8px">
        {#each sm.assign as a}
          {@const [ic, label, proto, sub] = smartLabel(a)}
          <span class="badge" title={sub}>
            {#if proto}<ProtoLogo id={proto} size={13} />{:else}<Icon name={ic} size={12} />{/if}
            {label}{#if sub && (ic === 'phone' || ic === 'laptop')}<span class="muted">&nbsp;· {sub}</span>{/if}
            <button class="x" title="Entfernen" onclick={() => (sm.assign = sm.assign.filter((x) => x !== a))}><Icon name="x" size={11} /></button>
          </span>
        {:else}
          <span class="muted small">Noch niemandem – unten hinzufügen</span>
        {/each}
      </div>
      <Picker items={smartPick} keep={false} placeholder="Alle, Server, Nutzer, Gerät oder Gerät ohne VPN suchen …" onpick={addSmartAssign} />
    </div>
    <div class="field">
      <span class="label"
        >Domains und Ausgangsgruppe <Info title="SmartDNS" wide>
          <p>Die eingetragenen Domains laufen über die gewählte Ausgangsgruppe – z. B. Netflix über „USA“, der Rest bleibt direkt.</p>
          <p><b>VPN-Geräte</b> (WireGuard, OpenVPN, VLESS; Hysteria2 nur über Server-Regeln): wirkt wie eine Ziel-Regel – der Verkehr zu diesen Zielen geht über den Ausgang der Gruppe, alle Ports.</p>
          <p><b>Geräte ohne VPN</b> (Fernseher, Konsole, DoH/DoT): Der Panel-DNS antwortet für diese Namen mit der Adresse des Servers; der Server reicht die HTTPS-Verbindung (Port 443) anhand des Namens über die Gruppe weiter. Die Verschlüsselung bleibt Ende-zu-Ende. Unverschlüsseltes HTTP (Port 80) und UDP/QUIC laufen so nicht – Apps weichen dann auf HTTPS aus.</p>
          <p>Damit Streamingdienste den Standort glauben, braucht es meist mehrere Domains (Anmeldung, Videoserver). Die Vorlagen enthalten die üblichen.</p>
          <p><b>Genau oder mit Platzhalter:</b> <code>netflix.com</code> gilt nur für genau diesen Namen. Platzhalter wirken nur, wo ein „*“ steht: <code>*.netflix.com</code> (alle Unterdomains, nicht netflix.com selbst – daher meist beides eintragen), <code>netflix.*</code> (andere Endungen), <code>ipv4-*.nflxvideo.net</code>. Feste Einträge haben Vorrang vor Mustern. Für Geräte ohne VPN steht „*“ nur für Zeichen ohne Punkte (Schutz des Proxys) – außer <code>*.</code> am Anfang: <code>netflix.*</code> passt dort auf <code>netflix.de</code>, nicht auf <code>netflix.co.uk</code>. Die Vorlagen tragen jede Domain samt <code>*.</code>-Eintrag ein.</p>
        </Info></span
      >
      {#each sm.routes as row, i}
        <div class="smartrow">
          <div class="row" style="gap:8px">
            <Icon name="route" size={15} />
            <select class="input" style="width:auto" bind:value={row.group}>
              {#each groupOpts as g}<option value={g.id}>{g.name}{g.enabled ? '' : ' (deaktiviert)'}</option>{/each}
            </select>
            <span class="tiny muted">{smartCount(row.domains)} Domains</span>
            <span class="grow"></span>
            <button class="btn sm icon ghost danger" title="Entfernen" onclick={() => (sm.routes = sm.routes.filter((_, j) => j !== i))}><Icon name="trash" size={14} /></button>
          </div>
          <textarea class="input mono" rows="4" bind:value={row.domains} placeholder={'netflix.com\n*.netflix.com\n*.nflxvideo.net'}></textarea>
          <div class="tiny muted">Ein Eintrag gilt nur für genau diesen Namen – Unterdomains mit <code>*.netflix.com</code>, andere Endungen mit <code>netflix.*</code>.</div>
        </div>
      {/each}
      <div class="row wrap" style="gap:6px">
        <button class="btn sm" onclick={() => addSmart(null)}><Icon name="plus" size={13} /> Weitere Gruppe</button>
        <span class="tiny muted">Vorlage:</span>
        {#each SMART_PRESETS as pr}<button class="btn sm ghost" title={pr[1].replaceAll('\n', ', ')} onclick={() => addSmart(pr)}>{pr[0]}</button>{/each}
      </div>
    </div>
    <label class="switch"><input type="checkbox" bind:checked={sm.enabled} /><span class="track"></span> Aktiv</label>
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (sOpen = false)}>Abbrechen</button>
    <button class="btn primary" onclick={saveSmart} disabled={!sm.name || !sm.routes.some((r) => r.domains.trim())}>{sCur ? 'Speichern' : 'Anlegen'}</button>
  {/snippet}
</Modal>

<Modal bind:open={lOpen} title={lCur ? `Liste ${lCur.name}` : 'Blockliste anlegen'} width={640}>
  <div class="stack">
    <div class="grid cols-2">
      <div class="field"><label for="l-name">Name</label><input id="l-name" class="input" bind:value={lf.name} /></div>
      <div class="field">
        <label for="l-mode">Art</label>
        <select id="l-mode" class="input" bind:value={lf.mode}>
          <option value="block">Sperren – diese Domains blockieren</option>
          <option value="allow">Freigeben – Ausnahmen für andere Listen</option>
        </select>
      </div>
    </div>
    <div class="field">
      <label for="l-url">Online-Liste <Info title="Online-Liste" text="Hosts-Datei, Adblock-Liste oder eine Domain pro Zeile, bis 1 000 000 Einträge. Der Server lädt sie im gewählten Abstand neu." /></label>
      <div class="row" style="gap:8px">
        <input id="l-url" class="input mono grow" bind:value={lf.url} placeholder="https://…/liste.txt" />
        <select class="input" style="width:auto" bind:value={lf.refresh} disabled={!lf.url}>
          {#each REFRESH as [h, label]}<option value={h}>{label}</option>{/each}
          {#if !REFRESH.some((r) => r[0] === lf.refresh)}<option value={lf.refresh}>alle {lf.refresh} Stunden</option>{/if}
        </select>
      </div>
    </div>
    <div class="field">
      <label for="l-entries">Eigene Einträge <span class="muted">(optional)</span></label>
      <textarea id="l-entries" class="input mono" rows="6" bind:value={lf.entries} placeholder={'werbung.example\ntracker.example'}></textarea>
    </div>
    <div class="field">
      <span class="label">Gilt in Filterprofil <Info title="Filterprofil" text="Eine Liste wirkt nur in einem Filterprofil. Das Profil bestimmt, für welche Geräte sie gilt (z. B. „Standard“ für alle Geräte)." /></span>
      {#if d.profiles.length}
        <div class="srvs">
          {#each d.profiles as p}
            <label class="srv">
              <input type="checkbox" checked={lf.profiles?.includes(p.id)} onchange={() => toggleLP(p.id)} />
              <span class="grow">{p.name}{p.enabled ? '' : ' (aus)'}</span>
              <span class="tiny muted">{p.assign.map((a) => assignLabel(a)[1]).slice(0, 3).join(', ') || 'niemandem zugeordnet'}</span>
            </label>
          {/each}
        </div>
        {#if !lf.profiles?.length}<div class="tiny warn-t" style="margin-top:6px">Ohne Profil wird die Liste nur geladen, sperrt aber nichts.</div>{/if}
      {:else}
        <label class="switch"><input type="checkbox" bind:checked={lf.mkStd} /><span class="track"></span> Profil „Standard“ für alle Geräte anlegen</label>
      {/if}
    </div>
    <label class="switch"><input type="checkbox" bind:checked={lf.enabled} /><span class="track"></span> Aktiv</label>
  </div>
  {#snippet footer()}
    <button class="btn" onclick={() => (lOpen = false)}>Abbrechen</button>
    <button class="btn primary" onclick={saveList} disabled={!lf.name}>{lCur ? 'Speichern' : 'Anlegen'}</button>
  {/snippet}
</Modal>

<DNSListBrowser bind:open={br.open} list={br.list} preset={br.preset} start={br.start} onchange={load} onadd={(pr) => openList(null, pr)} />

<style>
  .smartsum {
    gap: 6px 18px;
    margin-bottom: 12px;
    font-size: var(--fs-sm);
    align-items: center;
  }
  .statstrip {
    display: flex;
    align-items: center;
    gap: 10px;
    width: calc(100% - 28px);
    margin: 0 14px 10px;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--panel-2);
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .statstrip:hover {
    border-color: var(--accent);
  }
  .statstrip svg {
    width: 90px;
    height: 26px;
    flex-shrink: 0;
  }
  .statstrip path {
    fill: none;
    stroke: var(--accent);
    stroke-width: 1.5;
    vector-effect: non-scaling-stroke;
  }
  .statstrip .nums {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    font-size: var(--fs-sm);
  }
  .statstrip .nums .tiny {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .smartline {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .smartrow {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px;
    margin-bottom: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .cands {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .cands .chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 1px 4px 1px 9px;
    font-size: var(--fs-sm);
  }
  .cands .chip button {
    border: 0;
    background: none;
    cursor: pointer;
    color: var(--text-2);
    display: inline-flex;
    padding: 2px;
  }
  .cands .chip button:hover:not(:disabled) {
    color: var(--bad, #c33);
  }
  .infoline {
    margin-top: 14px;
  }
  .sub-h {
    margin: 6px 0 -4px;
    font-size: var(--fs-base);
  }
  tr.best td {
    background: var(--ok-soft);
  }
  .filtercard {
    margin-bottom: 0;
  }
  .fline {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }
  .linkbtn {
    border: none;
    background: none;
    padding: 0;
    font: inherit;
    color: var(--accent);
    cursor: pointer;
  }
  .warn-t {
    color: var(--warn);
  }
  .notice.okn {
    background: var(--ok-soft);
  }
  .kpi {
    font-size: var(--fs-xl);
    font-weight: 650;
    margin-top: 2px;
  }
  .bad-text {
    color: var(--bad);
  }
  .pausewrap {
    position: relative;
  }
  .pausemenu {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 10;
    min-width: 150px;
    padding: 5px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    box-shadow: var(--shadow-lg);
  }
  .pausemenu button,
  .morebtn {
    display: block;
    width: 100%;
    border: none;
    background: none;
    color: var(--text);
    font: inherit;
    font-size: var(--fs-sm);
    text-align: left;
    padding: 7px 9px;
    border-radius: 6px;
    cursor: pointer;
  }
  .morebtn {
    color: var(--accent);
    text-align: center;
    border-top: 1px solid var(--border);
    border-radius: 0;
  }
  .pausemenu button:hover,
  .morebtn:hover {
    background: var(--panel-2);
  }
  /* Rangliste: Anteil am ersten Platz als Balken hinter der Zeile */
  .rank {
    position: relative;
    isolation: isolate;
  }
  .rank::before {
    content: '';
    position: absolute;
    z-index: -1;
    left: 0;
    top: 3px;
    bottom: 3px;
    width: var(--p);
    border-radius: 0 4px 4px 0;
    background: color-mix(in srgb, var(--accent) 12%, transparent);
  }
  .rank.red::before {
    background: color-mix(in srgb, var(--bad) 12%, transparent);
  }
  .num2,
  .num3 {
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .num3 {
    min-width: 58px;
  }
  .toplist {
    display: flex;
    flex-direction: column;
  }
  .share {
    width: 80px;
    height: 6px;
    border-radius: 3px;
    background: var(--border);
    overflow: hidden;
    flex: none;
  }
  .share span {
    display: block;
    height: 100%;
    background: var(--accent);
  }
  .num {
    width: 44px;
    text-align: right;
  }
  .toprow {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 14px;
    border-top: 1px solid var(--border);
    min-width: 0;
  }
  .linkrow {
    background: none;
    border-left: none;
    border-right: none;
    border-bottom: none;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }
  .linkrow:hover {
    background: var(--panel-2);
  }
  .log td {
    vertical-align: top;
  }
  .namecell {
    word-break: break-all;
    max-width: 380px;
  }
  .devcell {
    max-width: 200px;
  }
  .detail {
    margin-top: 2px;
    max-width: 320px;
  }
  .gsearch {
    margin-bottom: var(--gap);
  }
  .ghit {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 8px 0 2px;
    border-top: 1px solid var(--border);
  }
  .ghit .badge {
    margin-top: 2px;
  }
  .gitems {
    display: flex;
    flex-wrap: wrap;
    gap: 2px 10px;
    margin-top: 2px;
    color: var(--text-2);
  }
  .strike {
    text-decoration: line-through;
    opacity: 0.6;
  }
  .lst {
    display: flex;
    flex-direction: column;
  }
  .lst.off {
    opacity: 0.6;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    padding: 10px 14px;
    border-top: 1px solid var(--border);
    margin-top: auto;
  }
  .url {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .label {
    font-weight: 600;
    font-size: var(--fs-md);
  }
  .srvs {
    display: flex;
    flex-direction: column;
    gap: 6px;
    max-height: 220px;
    overflow: auto;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    margin-top: 4px;
  }
  .srv {
    display: flex;
    gap: 8px;
    align-items: center;
    cursor: pointer;
  }
  .x {
    border: none;
    background: none;
    color: inherit;
    cursor: pointer;
    padding: 0;
    display: inline-flex;
    margin-left: 2px;
    opacity: 0.7;
  }
  .x:hover {
    opacity: 1;
  }
  textarea.input {
    resize: vertical;
    font-size: var(--fs-sm);
  }
  .ubg {
    margin-top: 8px;
    display: grid;
    gap: 3px;
  }
</style>
