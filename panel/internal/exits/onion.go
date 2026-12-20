package exits

import (
	"fmt"
	"net/netip"
)

// .onion über Tor-Ausgänge: Jede Tor-Instanz vergibt beim Auflösen eines .onion-Namens über ihren
// DNSPort eine Schein-Adresse aus OnionNet (AutomapHostsOnResolve) und setzt sie beim SOCKS-CONNECT
// von tun2socks wieder in den Namen um. Die Zuordnung kennt nur diese eine Instanz – deshalb:
//
//   - Der Panel-DNS fragt den DNSPort eines Tor-Ausgangs der Gruppe (OnionDNS), nie normale DNS-Server.
//   - Die Antwort-Adresse kommt in das Set ov<Gruppe>_<Ausgang> (LearnOnion, wie die Ausnahmen der
//     Block-Prüfung): Neue Verbindungen dorthin laufen über genau diesen Ausgang, auch wenn die Gruppe
//     je Ziel verteilt oder inzwischen auf einen anderen Ausgang gewechselt hat.
//
// OnionNet (198.18.0.0/15) ist reserviert (Benchmark-Netz) und nie öffentlich vergeben. Die Firewall
// (nftables private4) markiert Verbindungen dorthin wie öffentliche Ziele mit der Gruppe; die Sperre
// privater Netze verwirft sie nur auf dem Weg direkt ins Internet (eth0), nicht über Ausgänge.

// OnionNet: Bereich der Schein-Adressen (für alle Tor-Instanzen gleich).
const OnionNet = "198.18.0.0/15"

var onionPrefix = netip.MustParsePrefix(OnionNet)

// IsOnionAddr: Adresse aus dem Bereich der Schein-Adressen?
func IsOnionAddr(a netip.Addr) bool { return onionPrefix.Contains(a.Unmap()) }

// TorDNS: DNSPort eines Tor-Ausgangs.
func TorDNS(slot int) string { return fmt.Sprintf("127.0.0.1:%d", torDNSBase+slot) }

// OnionDNS: Tor-Ausgang, über den die Gruppe .onion-Namen auflöst – der aktive bzw. erste nutzbare
// in ihrer Reihenfolge, der ein Tor-Ausgang ist. addr = dessen DNSPort; ok = false: keiner.
func (m *Manager) OnionDNS(gid int64) (exit int64, addr string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byID := map[int64]*Exit{}
	for _, e := range m.lastExits {
		byID[e.ID] = e
	}
	for _, c := range m.routeLocked(gid, "", false) {
		if e := byID[c.Exit]; e != nil && e.Type == "tor" {
			return e.ID, TorDNS(e.Slot), true
		}
	}
	return 0, "", false
}

// LearnOnion: Schein-Adressen, die der Tor-Ausgang exit für die Gruppe gid vergeben hat – kommen in
// dessen Set, damit Verbindungen dorthin über genau diese Instanz laufen.
func (m *Manager) LearnOnion(env *Env, gid, exit int64, addrs []netip.Addr) {
	var own []netip.Addr
	for _, a := range addrs {
		if IsOnionAddr(a) {
			own = append(own, a.Unmap())
		}
	}
	if len(own) > 0 {
		m.learnIPs(env, ovKey{gid, exit}, own)
	}
}

// torOfGroupLocked: eingeschaltete Tor-Ausgänge einer Gruppe (bekommen immer ein Set). m.mu gesperrt.
func (m *Manager) torOfGroupLocked(g *Group) []int64 {
	var out []int64
	for _, id := range g.Exits {
		for _, e := range m.lastExits {
			if e.ID == id && e.Enabled && e.Type == "tor" && e.Slot > 0 {
				out = append(out, id)
			}
		}
	}
	return out
}

// torInGroupLocked: ist exit ein Tor-Ausgang der Gruppe gid? m.mu gesperrt.
func (m *Manager) torInGroupLocked(gid, exit int64) bool {
	for _, g := range m.lastGroups {
		if g.ID == gid {
			for _, id := range m.torOfGroupLocked(g) {
				if id == exit {
					return true
				}
			}
		}
	}
	return false
}
