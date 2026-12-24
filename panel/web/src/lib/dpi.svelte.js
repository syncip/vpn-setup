// Verkehrsanalyse: Farben, Namen und der gemeinsame Filter aller Unterseiten (pages/Traffic.svelte).

// 18 Kategorien (internal/dpi/apps.go) in 8 Farbgruppen; die Farbe hängt an der Gruppe, nie am Rang.
export const GROUPS = [
  ['media', 'Video & Musik', ['video', 'music']],
  ['game', 'Spiele', ['game']],
  ['chat', 'Nachrichten & Anrufe', ['chat']],
  ['web', 'Web & Einkaufen', ['web', 'news', 'shop']],
  ['social', 'Soziale Netze', ['social']],
  ['update', 'System & Updates', ['update']],
  ['work', 'Arbeit, KI & Entwicklung', ['work', 'ai', 'dev']],
  ['rest', 'Übriges', []],
];
const GROUP_OF = Object.fromEntries(GROUPS.flatMap(([g, , cats]) => cats.map((c) => [c, g])));
export const groupOf = (cat) => GROUP_OF[cat] || 'rest';
export const catColor = (cat) => `var(--k-${groupOf(cat)})`;

let regions = null;
export function country(cc) {
  if (!cc) return 'Land unbekannt';
  try {
    regions ||= new Intl.DisplayNames(['de'], { type: 'region' });
    return regions.of(cc) || cc;
  } catch {
    return cc;
  }
}

// Filter: { user, peer, app, cat, host, proto, cc, exit } → { v: Wert für die API, name: Anzeige }
export const FILTER_LABEL = { user: 'Nutzer', peer: 'Gerät', app: 'Anwendung', cat: 'Kategorie', host: 'Ziel', proto: 'Protokoll', cc: 'Land', exit: 'Weg' };
export const flt = $state({ f: {} });

export function setFilter(k, v, name) {
  const f = { ...flt.f };
  if (f[k]?.v === v) delete f[k];
  else f[k] = { v, name };
  flt.f = f;
}
export function dropFilter(k) {
  const f = { ...flt.f };
  delete f[k];
  if (k === 'user') delete f.peer; // das Gerät gehört zum Nutzer
  flt.f = f;
}
export const filterQuery = (f) => Object.entries(f).map(([k, x]) => `&${k}=${encodeURIComponent(x.v)}`).join('');

// Zeile einer Auswertung (GET /dpi) als Filter setzen; dim = Name der Liste
export function pickRow(dim, r) {
  if (dim === 'devices') {
    const [u, p] = r.key.split('/');
    if (p === '0') return setFilter('user', u, r.sub);
    return setFilter('peer', p, r.name);
  }
  const k = { users: 'user', apps: 'app', cats: 'cat', hosts: 'host', protos: 'proto', countries: 'cc', exits: 'exit' }[dim];
  if (k === 'cc' && !r.key) return; // „unbekannt“ lässt sich nicht filtern
  setFilter(k, r.key, dim === 'countries' ? country(r.key) : r.name);
}
