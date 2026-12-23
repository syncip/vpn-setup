// Bekannte DNS-Server beim Namen nennen (1.1.1.1:53 → Cloudflare); groups: Unbound je Ausgangsgruppe
const KNOWN = { '127.0.0.1:5335': 'Unbound', '1.1.1.1': 'Cloudflare', '1.0.0.1': 'Cloudflare', '8.8.8.8': 'Google', '8.8.4.4': 'Google', '9.9.9.9': 'Quad9', '149.112.112.112': 'Quad9', '94.140.14.140': 'AdGuard', '208.67.222.222': 'OpenDNS', '76.76.2.0': 'Control D', '185.222.222.222': 'DNS.SB' };
export const srvHost = (a) => a.replace(/:53$/, '');
export function srvName(a, groups = []) {
  const g = groups?.find((x) => x.addr === a);
  return g ? `Unbound · ${g.name}` : KNOWN[srvHost(a)] || srvHost(a);
}
