package engine

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"vpnpanel/internal/proto"
)

// fakeDNS: UDP-DNS-Server, der jede A-Anfrage mit a beantwortet; n zählt die Anfragen.
func fakeDNS(t *testing.T, a [4]byte) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	n := &atomic.Int64{}
	go func() {
		buf := make([]byte, 1500)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.Add(1)
			var p dnsmessage.Parser
			h, _ := p.Start(buf[:k])
			q, _ := p.Question()
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 3600}, dnsmessage.AResource{A: a})
			}
			out, _ := b.Finish()
			_, _ = pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().String(), n
}

// TestDNSOnion: .onion geht nur an den DNSPort des Tor-Ausgangs der Gruppe – nie an normale
// DNS-Server; ohne Tor-Ausgang NXDOMAIN.
func TestDNSOnion(t *testing.T) {
	e, _ := newTest(t)
	upAddr, upN := fakeDNS(t, [4]byte{203, 0, 113, 5})
	torAddr, torN := fakeDNS(t, [4]byte{198, 18, 0, 7})
	oldUp, oldRes := dnsUpstream, onionResolver
	dnsUpstream = []string{upAddr}
	onionResolver = func(_ *Engine, group int64) (int64, string, bool) {
		if group == 5 {
			return 2, torAddr, true
		}
		return 0, "", false
	}
	defer func() { dnsUpstream, onionResolver = oldUp, oldRes }()

	viaTor := &proto.Policy{Key: "tor", Rules: []proto.RouteRule{{ID: 9, All: true, Group: 5}}}
	viaWG := &proto.Policy{Key: "wg", Rules: []proto.RouteRule{{ID: 10, All: true, Group: 6}}}
	direct := &proto.Policy{Key: "direct"}
	e.dns.configure(e, []srcPolicy{
		{pfx: netip.MustParsePrefix("10.8.0.2/32"), pol: viaTor, peer: 1, dns: true},
		{pfx: netip.MustParsePrefix("10.8.0.3/32"), pol: viaWG, peer: 2, dns: true},
		{pfx: netip.MustParsePrefix("10.8.0.4/32"), pol: direct, peer: 3, dns: true},
	}, &routing{Groups: map[int64]proto.GroupRoute{5: {ID: 5, Enabled: true}, 6: {ID: 6, Enabled: true}}})

	onion := "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion."
	rc, got := answers(t, e.dns.handle(e, netip.MustParseAddr("10.8.0.2"), dnsQuery(onion, dnsmessage.TypeA), false))
	if rc != dnsmessage.RCodeSuccess || len(got) != 1 || got[0] != "198.18.0.7" || torN.Load() != 1 {
		t.Fatalf("über Tor: %v %v (Tor gefragt: %d)", rc, got, torN.Load())
	}
	// IPv6: leer, Tor wird nicht gefragt
	if rc, got := answers(t, e.dns.handle(e, netip.MustParseAddr("10.8.0.2"), dnsQuery(onion, dnsmessage.TypeAAAA), false)); rc != dnsmessage.RCodeSuccess || len(got) != 0 || torN.Load() != 1 {
		t.Fatalf("AAAA: %v %v", rc, got)
	}
	// nicht zwischengespeichert: jede Anfrage geht an Tor (die Instanz kann neu gestartet sein)
	e.dns.handle(e, netip.MustParseAddr("10.8.0.2"), dnsQuery(onion, dnsmessage.TypeA), false)
	if torN.Load() != 2 {
		t.Fatalf("zwischengespeichert (Tor gefragt: %d)", torN.Load())
	}
	// Gruppe ohne Tor und direkter Weg: NXDOMAIN, ohne irgendeinen DNS-Server zu fragen
	for _, dev := range []string{"10.8.0.3", "10.8.0.4"} {
		if rc, _ := answers(t, e.dns.handle(e, netip.MustParseAddr(dev), dnsQuery("Sub."+onion, dnsmessage.TypeA), false)); rc != dnsmessage.RCodeNameError {
			t.Fatalf("%s: %v", dev, rc)
		}
	}
	if upN.Load() != 0 || torN.Load() != 2 {
		t.Fatalf(".onion an DNS-Server verraten (normal %d, Tor %d)", upN.Load(), torN.Load())
	}
	// normale Namen laufen weiter wie bisher
	if _, got := answers(t, e.dns.handle(e, netip.MustParseAddr("10.8.0.4"), dnsQuery("example.org.", dnsmessage.TypeA), false)); len(got) != 1 || upN.Load() != 1 {
		t.Fatalf("normaler Name: %v", got)
	}
}
