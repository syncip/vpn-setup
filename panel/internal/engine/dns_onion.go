package engine

import (
	"golang.org/x/net/dns/dnsmessage"

	"vpnpanel/internal/exits"
)

// .onion-Namen (RFC 7686) löst der Panel-DNS nie über normale DNS-Server auf – das verriete die
// Onion-Adresse an den Anbieter und brächte ohnehin nur NXDOMAIN. Läuft das Gerät über eine Gruppe
// mit Tor-Ausgang, fragt er dessen DNSPort: Tor antwortet mit einer Schein-Adresse, die der Manager
// fest an diese Tor-Instanz bindet (exits/onion.go). Sonst: NXDOMAIN.

const onionTTL = 60 // kurz: nach einem Neustart von Tor kennt die Instanz ihre Schein-Adressen nicht mehr

// onionResolver: Tor-Ausgang der Gruppe und dessen DNSPort (Tests ersetzen ihn).
var onionResolver = func(e *Engine, group int64) (int64, string, bool) { return e.Exits.OnionDNS(group) }

// onion beantwortet eine Anfrage nach einem .onion-Namen. group = Gruppe, über die das Ziel liefe.
// action: ok | blocked | error (für das Protokoll).
func (g *dnsGate) onion(e *Engine, hdr dnsmessage.Header, q dnsmessage.Question, query []byte, group int64) (resp []byte, action, detail string) {
	nx := func(why string) ([]byte, string, string) {
		return dnsReply(hdr, q, dnsmessage.RCodeNameError, nil, onionTTL), "blocked", why
	}
	if group == 0 || e.Exits == nil {
		return nx(".onion nur über einen Tor-Ausgang (Ziel-Regel mit Tor)")
	}
	g.mu.Lock()
	gr, ok := g.groups[group]
	g.mu.Unlock()
	if !ok || !gr.Enabled {
		return nx(".onion nur über einen Tor-Ausgang (Gruppe aus)")
	}
	exit, addr, ok := onionResolver(e, group)
	if !ok {
		return nx(".onion nur über einen Tor-Ausgang – die Gruppe hat gerade keinen nutzbaren")
	}
	via := "Onion über Tor-Ausgang „" + e.Exits.ExitName(exit) + "“"
	if q.Type != dnsmessage.TypeA {
		// Schein-Adressen gibt es nur für IPv4 (Ausgänge können nur IPv4)
		return dnsReply(hdr, q, dnsmessage.RCodeSuccess, nil, onionTTL), "ok", via + ": nur IPv4"
	}
	raw := exchangeOne(query, addr, 0, false, dnsTimeout) // Tors DNSPort kann nur UDP
	if raw == nil {
		return nil, "error", via + ": Tor antwortet nicht"
	}
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return nil, "error", via + ": ungültige Antwort von Tor"
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return dnsReply(hdr, q, h.RCode, nil, onionTTL), "ok", via + ": Tor kennt den Namen nicht"
	}
	addrs := answerAddrs(raw)
	var own = addrs[:0:0]
	for _, a := range addrs {
		if exits.IsOnionAddr(a) {
			own = append(own, a)
		}
	}
	if len(own) == 0 {
		return dnsReply(hdr, q, dnsmessage.RCodeNameError, nil, onionTTL), "error", via + ": keine Schein-Adresse von Tor (Tor-Ausgang neu einrichten)"
	}
	e.Exits.LearnOnion(e.exitEnv(), group, exit, own)
	return dnsReply(hdr, q, dnsmessage.RCodeSuccess, own, onionTTL), "ok", via
}
