package engine

// Panel-DNS: Weiterreichen an Upstream-Server, Server-Statistik und DNS-Speedtest.

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"vpnpanel/internal/exits"
	"vpnpanel/internal/proto"
)

// ---------- Weiterreichen ----------

// dnsExchange schickt die Anfrage unverändert an den ersten Server, der antwortet.
func dnsExchange(query []byte, servers []string, mark uint32, tcp bool) []byte {
	for _, srv := range servers {
		if resp := exchangeOne(query, srv, mark, tcp, dnsTimeout); resp != nil {
			return resp
		}
	}
	return nil
}

// exchangeOne: eine Anfrage an einen Server (nil = keine passende Antwort).
func exchangeOne(query []byte, srv string, mark uint32, tcp bool, timeout time.Duration) []byte {
	// Lokale Ziele (Unbound der Gruppe auf 127.0.0.1) brauchen keine Markierung: die Tabelle „local“
	// greift ohnehin zuerst, und ohne CAP_NET_ADMIN schlüge SO_MARK fehl.
	if ap, err := netip.ParseAddrPort(srv); err == nil && ap.Addr().IsLoopback() {
		mark = 0
	}
	d := exits.Dialer(mark)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	network := "udp"
	if tcp {
		network = "tcp"
	}
	if mark != 0 { // Ausgänge können nur IPv4
		network += "4"
	}
	c, err := d.DialContext(ctx, network, srv)
	cancel()
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	var resp []byte
	if tcp {
		if writeFrame(c, query) == nil {
			resp, _ = readFrame(c)
		}
	} else if _, err := c.Write(query); err == nil {
		buf := make([]byte, 4096)
		if n, err := c.Read(buf); err == nil && n >= 12 {
			resp = buf[:n]
		}
	}
	if len(resp) >= 12 && resp[0] == query[0] && resp[1] == query[1] {
		return resp
	}
	return nil
}

// Auswahl der Server: Antwortzeiten und Ausfälle werden je Server UND Weg geführt (direkt bzw. über
// eine Ausgangsgruppe) – sonst ließe ein lahmer Ausgang denselben Server auch direkt schlecht aussehen.
// Fällt ein Server mehrmals hintereinander oder sehr oft aus, pausiert er und kommt nur noch als letzter
// dran. Nachgemessen wird mit Kopien echter Anfragen im Hintergrund, darauf wartet kein Gerät.

const (
	dnsFailRow   = 3                // so viele Ausfälle in Folge (verschiedene Fragen) → Pause
	dnsLossMax   = 0.3              // gleitender Anteil der Ausfälle, ab dem pausiert wird
	dnsPauseMin  = 15 * time.Second // erste Pause, verdoppelt sich bis dnsPauseMax
	dnsPauseMax  = 2 * time.Minute
	dnsProbeEach = 20 // jede so vielte Anfrage misst nebenbei einen der gerade nicht gefragten Server
)

// srvKey: Schlüssel der Messwerte (Server, bei Ausgangsgruppen mit deren Markierung).
func srvKey(srv string, mark uint32) string {
	if mark == 0 {
		return srv
	}
	if ap, err := netip.ParseAddrPort(srv); err == nil && ap.Addr().IsLoopback() {
		return srv // Unbound der Gruppe: eigene Adresse je Gruppe
	}
	return fmt.Sprintf("%s|%d", srv, mark)
}

// splitKey: Gegenstück zu srvKey.
func splitKey(key string) (string, uint32) {
	srv, m, ok := strings.Cut(key, "|")
	if !ok {
		return key, 0
	}
	return srv, uint32(atoi(m, 0))
}

// plan legt die Reihenfolge der Server fest und nennt die, die nebenbei gemessen werden sollen:
//   - order: der Reihe nach (zweiter Server nur, wenn der erste nicht antwortet)
//   - fastest: zuerst der Server mit der besten gemessenen Antwortzeit
//   - roundrobin: reihum, deutlich langsamere Server setzen aus
//   - parallel: an bis zu drei Server gleichzeitig, die erste Antwort gilt (am schnellsten, mehr Last)
//
// Pausierte Server stehen immer hinten. down = alle pausieren.
func (g *dnsGate) plan(servers []string, mark uint32, now time.Time) (order, probe []string, strategy string, down bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	strategy = g.strategy
	g.rr++
	n := int(g.rr)
	var up, paused []string
	for _, srv := range servers {
		st := g.srv[srvKey(srv, mark)]
		if st == nil || st.until.IsZero() || g.ubStateOf(srv) != nil { // Unbound hat eine eigene Prüfung
			up = append(up, srv)
			continue
		}
		paused = append(paused, srv)
		if now.After(st.until) { // Pause vorbei: im Hintergrund nachsehen, bis dahin weiter hinten
			st.until = now.Add(dnsPauseMin)
			probe = append(probe, srv)
		}
	}
	score := func(srv string) float64 {
		if st := g.srv[srvKey(srv, mark)]; st != nil {
			return st.ms
		}
		return 0 // unbekannte Server zuerst ausprobieren
	}
	byScore := func(l []string) {
		sort.SliceStable(l, func(i, j int) bool { return score(l[i]) < score(l[j]) })
	}
	var idle []string // gerade nicht gefragt
	switch {
	case len(up) < 2:
	case strategy == "fastest":
		byScore(up)
		idle = up[1:]
	case strategy == "parallel":
		if len(up) > 3 {
			byScore(up)
			idle = up[3:]
		}
	case strategy == "roundrobin":
		sorted := append([]string(nil), up...)
		byScore(sorted)
		best := score(sorted[0])
		limit := max(best*4, best+80)
		var fast, slow []string
		for _, srv := range up {
			if score(srv) <= limit {
				fast = append(fast, srv)
			} else {
				slow = append(slow, srv)
			}
		}
		k := n % len(fast)
		up = append(append(append([]string(nil), fast[k:]...), fast[:k]...), slow...)
		idle = slow
	}
	if len(idle) > 0 && n%dnsProbeEach == 0 {
		probe = append(probe, idle[(n/dnsProbeEach)%len(idle)])
	}
	return append(append([]string(nil), up...), paused...), probe, strategy, len(up) == 0
}

// exchange verteilt die Anfrage nach der eingestellten Strategie (siehe plan).
func (g *dnsGate) exchange(query []byte, servers []string, mark uint32, tcp bool) ([]byte, string) {
	servers = g.skipDown(servers)
	if len(servers) == 0 {
		return nil, ""
	}
	order, probe, strategy, down := g.plan(servers, mark, time.Now())
	for _, srv := range probe {
		go g.measure(query, []string{srv}, mark, tcp)
	}
	if down && mark != 0 {
		// Über diese Gruppe antwortet gerade keiner: nicht erst alle Wartezeiten absitzen, sonst gibt
		// das Gerät auf, bevor der direkte Weg (handleWith) an der Reihe ist.
		return nil, order[0]
	}
	if strategy != "parallel" || len(order) < 2 {
		return g.measure(query, order, mark, tcp)
	}
	// pausierte Server nicht gleichzeitig fragen, sondern nur, wenn die anderen nicht antworten
	first, rest := order, []string(nil)
	if n := min(3, g.activeCount(order, mark)); n > 0 && n < len(order) {
		first, rest = order[:n], order[n:]
	} else if len(order) > 3 {
		first, rest = order[:3], order[3:]
	}
	type res struct {
		b   []byte
		srv string
	}
	ch := make(chan res, len(first))
	for _, srv := range first {
		go func(srv string) {
			b, s := g.measure(query, []string{srv}, mark, tcp)
			ch <- res{b, s}
		}(srv)
	}
	last := ""
	for range first {
		r := <-ch
		if r.b != nil {
			return r.b, r.srv
		}
		last = r.srv
	}
	if len(rest) > 0 {
		return g.measure(query, rest, mark, tcp)
	}
	return nil, last
}

// activeCount: wie viele Server am Anfang der Reihenfolge nicht pausieren.
func (g *dnsGate) activeCount(order []string, mark uint32) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, srv := range order {
		if st := g.srv[srvKey(srv, mark)]; st != nil && !st.until.IsZero() && g.ubStateOf(srv) == nil {
			return i
		}
	}
	return len(order)
}

// measure fragt der Reihe nach und merkt sich Antwortzeiten bzw. Ausfälle je Server.
func (g *dnsGate) measure(query []byte, servers []string, mark uint32, tcp bool) ([]byte, string) {
	last := ""
	for _, srv := range servers {
		last = srv
		t := time.Now()
		resp := exchangeOne(query, srv, mark, tcp, dnsTimeout)
		ms := float64(time.Since(t).Microseconds()) / 1000
		if st := g.ubStateOf(srv); st != nil {
			st.note(resp != nil)
		}
		g.noteServer(srvKey(srv, mark), query, resp != nil, ms, time.Now())
		if resp != nil {
			return resp, srv
		}
	}
	return nil, last
}

// noteServer verbucht eine Antwort bzw. einen Ausfall und setzt oder beendet die Pause.
func (g *dnsGate) noteServer(key string, query []byte, ok bool, ms float64, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.srv == nil {
		g.srv = map[string]*srvStat{}
	}
	s := g.srv[key]
	if s == nil {
		s = &srvStat{ms: ms}
		g.srv[key] = s
	}
	s.last = now
	if ok {
		s.ok++
		s.ms = s.ms*0.8 + ms*0.2
		s.loss *= 0.95
		if !s.until.IsZero() { // zurück aus der Pause: nicht beim nächsten Ausfall gleich wieder
			s.until, s.loss = time.Time{}, min(s.loss, dnsLossMax/2)
		}
		s.row = 0
		if s.loss < 0.05 {
			s.pause = 0
		}
		return
	}
	s.fail++
	s.ms = s.ms*0.5 + float64(dnsTimeout.Milliseconds())*0.5
	// Wiederholte Versuche derselben Frage zählen nur einmal: An manchen Namen scheitert jeder Server.
	q := ""
	if len(query) > 12 {
		q = string(query[12:])
	}
	if q != "" && q == s.lastFail {
		return
	}
	s.lastFail = q
	s.row++
	s.loss = s.loss*0.95 + 0.05
	if s.row >= dnsFailRow || s.loss > dnsLossMax || s.pause > 0 && !s.until.IsZero() {
		s.pause = min(max(s.pause*2, dnsPauseMin), dnsPauseMax)
		s.until = now.Add(s.pause)
	}
}

// DNSServerStat: gemessene Werte eines DNS-Servers im laufenden Betrieb (für die Oberfläche).
type DNSServerStat struct {
	Server string  `json:"server"`
	Via    string  `json:"via,omitempty"` // Ausgangsgruppe, über die gefragt wurde ("" = direkt)
	MS     float64 `json:"ms"`
	OK     int     `json:"ok"`
	Fail   int     `json:"fail"`
	Last   int64   `json:"last"`
	Paused bool    `json:"paused,omitempty"` // fällt zu oft aus, wird gerade nur als letzter gefragt
}

// DNSServerStats: Antwortzeiten der benutzten DNS-Server seit dem Start.
func (e *Engine) DNSServerStats() []DNSServerStat {
	g := &e.dns
	g.mu.Lock()
	defer g.mu.Unlock()
	names := map[uint32]string{}
	for _, gr := range g.groups {
		names[gr.Mark] = gr.Name
	}
	out := []DNSServerStat{}
	for k, s := range g.srv {
		srv, mark := splitKey(k)
		via := ""
		if mark != 0 {
			if via = names[mark]; via == "" {
				via = "gelöschte Gruppe"
			}
		}
		out = append(out, DNSServerStat{Server: srv, Via: via, MS: float64(int(s.ms*10)) / 10, OK: s.ok, Fail: s.fail, Last: s.last.Unix(),
			Paused: !s.until.IsZero() && g.ubStateOf(srv) == nil})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MS != out[j].MS {
			return out[i].MS < out[j].MS
		}
		return out[i].Server+out[i].Via < out[j].Server+out[j].Via
	})
	return out
}

// ---------- DNS-Speedtest ----------

// DNSCandidate: öffentlicher DNS-Server für den Speedtest.
type DNSCandidate struct {
	Addr string `json:"addr"`
	Name string `json:"name"`
	Note string `json:"note"`
}

// DNSCandidates: bekannte DNS-Server mit normalem DNS (Port 53).
var DNSCandidates = []DNSCandidate{
	{"1.1.1.1", "Cloudflare", "schnell, protokolliert kaum"},
	{"1.0.0.1", "Cloudflare (2)", ""},
	{"8.8.8.8", "Google", ""},
	{"8.8.4.4", "Google (2)", ""},
	{"9.9.9.9", "Quad9", "sperrt bekannte Schadseiten"},
	{"149.112.112.112", "Quad9 (2)", ""},
	{"94.140.14.140", "AdGuard ungefiltert", ""},
	{"208.67.222.222", "OpenDNS", ""},
	{"76.76.2.0", "Control D ungefiltert", ""},
	{"185.222.222.222", "DNS.SB", ""},
}

// DNSSpeed: Ergebnis eines Servers.
type DNSSpeed struct {
	Addr     string  `json:"addr"`
	Name     string  `json:"name"`
	Note     string  `json:"note,omitempty"`
	Current  bool    `json:"current"`  // steht in den Einstellungen
	Median   float64 `json:"median"`   // ms, bekannte Namen (beim Server meist im Speicher)
	Uncached float64 `json:"uncached"` // ms, zufällige Namen (Server muss selbst nachfragen)
	OK       int     `json:"ok"`
	Total    int     `json:"total"`
}

var speedNames = []string{"google.com", "youtube.com", "facebook.com", "amazon.de", "wikipedia.org", "netflix.com", "apple.com", "microsoft.com",
	"whatsapp.net", "instagram.com", "cloudflare.com", "github.com"}

// DNSSpeedTest misst die eingestellten und die bekannten öffentlichen DNS-Server direkt vom Server aus
// (nicht über Ausgangsgruppen): Median über bekannte Namen und über zufällige Unterdomains.
func (e *Engine) DNSSpeedTest(extra []string) []DNSSpeed {
	current := map[string]bool{}
	cands := e.DNSCandidateList()
	list, _ := ParseUpstream(e.Setting("dns_upstream"))
	var targets []DNSSpeed
	seen := map[string]bool{}
	add := func(addr, name, note string) {
		hp := hostPort53(addr)
		if seen[hp] {
			return
		}
		seen[hp] = true
		targets = append(targets, DNSSpeed{Addr: addr, Name: name, Note: note, Current: current[hp]})
	}
	for _, s := range list {
		current[hostPort53(s)] = true
	}
	for _, s := range list {
		name := "eingestellt"
		for _, c := range cands {
			if c.Addr == s {
				name = c.Name
			}
		}
		add(s, name, "")
	}
	for _, s := range extra {
		add(s, "eigener", "")
	}
	for _, c := range cands {
		add(c.Addr, c.Name, c.Note)
	}
	if e.unboundInstalled() && (e.Setting("dns_resolver") == "unbound" || e.Sys.Exists(unboundBin)) && !e.Sys.DryRun() {
		add(unboundAddr, "Unbound (lokal)", "löst selbst auf, ohne fremden DNS-Anbieter")
	}
	var wg sync.WaitGroup
	for i := range targets {
		wg.Add(1)
		go func(t *DNSSpeed) {
			defer wg.Done()
			srv := hostPort53(t.Addr)
			var known, fresh []float64
			for round := 0; round < 2; round++ {
				for _, n := range speedNames {
					if t.Total >= 3 && t.OK == 0 {
						return // antwortet nicht – nicht weiter warten
					}
					if ms, ok := speedQuery(srv, n); ok {
						known = append(known, ms)
						t.OK++
					}
					t.Total++
				}
			}
			for i := 0; i < 6; i++ {
				n := fmt.Sprintf("x%s.%s", proto.RandHex(5), speedNames[i])
				if ms, ok := speedQuery(srv, n); ok {
					fresh = append(fresh, ms)
					t.OK++
				}
				t.Total++
			}
			t.Median, t.Uncached = median(known), median(fresh)
		}(&targets[i])
	}
	wg.Wait()
	sort.SliceStable(targets, func(i, j int) bool {
		a, b := targets[i], targets[j]
		if (a.OK == 0) != (b.OK == 0) {
			return b.OK == 0
		}
		return a.Median+a.Uncached/4 < b.Median+b.Uncached/4
	})
	return targets
}

func speedQuery(srv, name string) (float64, bool) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true})
	_ = b.StartQuestions()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return 0, false
	}
	_ = b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return 0, false
	}
	t := time.Now()
	resp := exchangeOne(q, srv, 0, false, 2*time.Second)
	if resp == nil {
		return 0, false
	}
	return float64(time.Since(t).Microseconds()) / 1000, true
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	m := v[len(v)/2]
	if len(v)%2 == 0 {
		m = (v[len(v)/2-1] + v[len(v)/2]) / 2
	}
	return float64(int(m*10)) / 10
}

// answerAddrs: alle öffentlichen IPv4-Adressen (A-Einträge) aus einer Antwort.
func answerAddrs(resp []byte) []netip.Addr {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return nil
	}
	if p.SkipAllQuestions() != nil {
		return nil
	}
	var out []netip.Addr
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypeA && h.Class == dnsmessage.ClassINET {
			r, err := p.AResource()
			if err != nil {
				break
			}
			a := netip.AddrFrom4(r.A)
			if !a.IsUnspecified() && !a.IsLoopback() && !a.IsPrivate() {
				out = append(out, a)
			}
			continue
		}
		if p.SkipAnswer() != nil {
			break
		}
	}
	return out
}

// DNSCheck: Was passiert mit einem Namen für ein Gerät? (Prüfen-Feld in der Oberfläche)
type DNSCheck struct {
	Action string `json:"action"` // blocked | rewritten | ok
	Detail string `json:"detail"`
	Via    int64  `json:"via"`
	Doh    bool   `json:"doh"`
	Dev    bool   `json:"device"` // Gerät nutzt den Panel-DNS
	Prof   string `json:"profile"`
}

// CheckDNS wertet einen Namen für ein Gerät aus, ohne ihn aufzulösen.
func (e *Engine) CheckDNS(peerID int64, name string) DNSCheck {
	name = cleanDomain(name)
	g := &e.dns
	g.mu.Lock()
	var s *srcPolicy
	for i := range g.srcs {
		if g.srcs[i].peer == peerID {
			x := g.srcs[i]
			s = &x
			break
		}
	}
	g.mu.Unlock()
	out := DNSCheck{Action: "ok"}
	if s == nil {
		out.Detail = "Gerät nutzt den Panel-DNS nicht (aus, nicht verbunden oder kein WireGuard/OpenVPN)"
		return out
	}
	out.Dev, out.Doh = true, s.doh
	if s.filt != nil {
		out.Prof = s.filt.Name
	}
	if act, detail, addrs := s.filt.verdict(name); act == "blocked" && g.paused(time.Now()) {
		out.Detail = "Filter gerade pausiert, sonst gesperrt: " + detail
	} else if act != "" {
		out.Action, out.Detail = act, detail
		if act == "rewritten" {
			var a []string
			for _, x := range addrs {
				a = append(a, x.String())
			}
			out.Detail += " → " + strings.Join(a, ", ")
		}
		return out
	} else if detail != "" {
		out.Detail = detail
	}
	if s.doh && proto.DomainSuffixMatch(dohHosts, name) {
		out.Action, out.Detail = "blocked", "verschlüsseltes DNS (DoH) – würde am Panel vorbeigehen"
		return out
	}
	if r, ok := s.pol.MatchDomain(name); ok {
		out.Via = r.Group
		out.Detail = strings.TrimSpace(out.Detail + " Ziel-Regel")
	} else if ag, ok := s.pol.AllGroup(); ok {
		out.Via = ag
	}
	return out
}
