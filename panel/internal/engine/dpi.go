package engine

// Verkehrsanalyse („Deep Packet Inspection“): welches Gerät spricht mit welchem Ziel, welche Anwendung
// steckt dahinter, über welchen Ausgang und in welches Land geht es, und wie viel ist es.
//
//	Wohin    Mitschnitt der Verbindungsanfänge (internal/dpi): Servername aus TLS/QUIC/HTTP; fehlt er, der
//	         Name, den das Gerät zuletzt beim Panel-DNS für die Adresse bekommen hat
//	Wie viel conntrack mit Zählern (net.netfilter.nf_conntrack_acct), alle paar Sekunden als Zuwachs
//	Wer      WireGuard/OpenVPN: Tunneladresse · VLESS: Markierung von Xray (Nutzer) · Hysteria2 und Proxy:
//	         die Dienste führen ihre Verbindungen selbst (proto.Streamer)
//	Weg      Markierung des Ausgangs in conntrack (exits/pins.go)
//
// Ab Werk aus. Gespeichert werden Summen je Stunde (store/dpi.go), nie Inhalte oder Adresszeilen.

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vpnpanel/internal/dpi"
	"vpnpanel/internal/exits"
	"vpnpanel/internal/proto"
	"vpnpanel/internal/proto/proxy"
	"vpnpanel/internal/store"
)

const (
	dpiSlow     = 10 * time.Second
	dpiFast     = 3 * time.Second
	dpiHitKeep  = 2 * time.Minute
	dpiNameKeep = 6 * time.Hour
	dpiMaxHits  = 50000
	dpiMaxHosts = 400 // verschiedene Ziele je Zugang und Stunde, darüber „weitere Ziele“
	dpiMoreHost = "*" // … unter dieser Kennung
	dpiMaxLive  = 400
	dpiTable    = "vpndpi"
	dpiAcct     = "net.netfilter.nf_conntrack_acct"
)

// dpiNft: Markierung von Xray (Nutzer) in die Verbindung übernehmen – nach der Wahl des Ausgangs
// (exits/pins.go, Priorität -160), damit conntrack beides zeigt.
const dpiNft = "add table inet " + dpiTable + "\ndelete table inet " + dpiTable + "\ntable inet " + dpiTable + ` {
	chain out {
		type filter hook output priority -145; policy accept;
		meta mark & 0x00ffffff != 0x0 ct mark set meta mark
	}
}
`

type dpiHit struct {
	dpi.Hit
	at time.Time
}

type dpiNameKey struct {
	peer int64 // 0 = aus dem Mitschnitt, für alle
	addr netip.Addr
}

// DPIFlow: laufende Verbindung (Live-Ansicht).
type DPIFlow struct {
	ID       string  `json:"id"`
	User     int64   `json:"user"`
	Peer     int64   `json:"peer"` // 0 = Nutzer hat mehrere VLESS-Zugänge
	Host     string  `json:"host"`
	IP       string  `json:"ip"`
	Port     uint16  `json:"port"`
	App      string  `json:"app"`
	Proto    string  `json:"proto"`
	CC       string  `json:"cc"`
	Exit     int64   `json:"exit"`
	Up       int64   `json:"up"`
	Down     int64   `json:"down"`
	RateUp   float64 `json:"rate_up"`
	RateDown float64 `json:"rate_down"`
	Since    int64   `json:"since"`
	Last     int64   `json:"last"`

	key       dpi.Key
	hit       string
	rawUp     int64
	rawDown   int64
	seen      uint64
	sinceTime time.Time
}

// DPIState: Zustand für die Oberfläche.
type DPIState struct {
	Enabled bool   `json:"enabled"`
	Running bool   `json:"running"`
	Err     string `json:"err,omitempty"`
	Hosts   bool   `json:"hosts"`
	Days    int    `json:"days"`
	Since   int64  `json:"since"` // älteste gespeicherte Stunde
}

type dpiState struct {
	on      atomic.Bool
	mu      sync.Mutex
	hits    map[dpi.Key]dpiHit
	names   map[dpiNameKey]nameRec
	flows   map[string]*DPIFlow
	agg     map[store.DPIKey]*store.DPIVal
	aggHour int64
	hosts   map[int64]map[string]bool // Zugang (bzw. -Nutzer) → Ziele dieser Stunde
	gen     uint64
	last    time.Time
	watched time.Time
	errs    map[string]string
	kick    chan struct{}
	once    sync.Once
}

func (d *dpiState) init() {
	d.once.Do(func() { d.kick = make(chan struct{}, 1) })
	d.hits, d.names = map[dpi.Key]dpiHit{}, map[dpiNameKey]nameRec{}
	d.flows, d.agg = map[string]*DPIFlow{}, map[store.DPIKey]*store.DPIVal{}
	d.hosts, d.errs = map[int64]map[string]bool{}, map[string]string{}
	d.gen, d.last = 0, time.Time{}
}

func (d *dpiState) setErr(k string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.errs == nil {
		d.errs = map[string]string{}
	}
	if err == nil {
		delete(d.errs, k)
	} else {
		d.errs[k] = err.Error()
	}
}

// hit: Verbindungsanfang aus dem Mitschnitt.
func (d *dpiState) hit(k dpi.Key, h dpi.Hit) {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.hits) >= dpiMaxHits {
		return
	}
	if old, ok := d.hits[k]; ok && old.Host != "" && h.Host == "" {
		return
	}
	d.hits[k] = dpiHit{h, now}
	if h.Host != "" {
		d.name(0, k.Dst.Addr(), h.Host, now)
	}
}

func (d *dpiState) name(peer int64, a netip.Addr, name string, now time.Time) {
	if len(d.names) >= dpiMaxHits {
		for k, r := range d.names {
			if now.After(r.exp) {
				delete(d.names, k)
			}
		}
		if len(d.names) >= dpiMaxHits {
			clear(d.names)
		}
	}
	d.names[dpiNameKey{peer, a.Unmap()}] = nameRec{name, now.Add(dpiNameKeep)}
}

// learnName: Antwort des Panel-DNS an ein Gerät (Adresse → Name).
func (d *dpiState) learnName(peer int64, name string, resp []byte) {
	if peer <= 0 || !d.on.Load() {
		return
	}
	if name = dpi.CleanHost(name); name == "" {
		return
	}
	addrs := answerAddrs(resp)
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range addrs {
		d.name(peer, a, name, now)
	}
}

// hostOf: Name und erkanntes Protokoll einer Verbindung; mu gehalten.
func (d *dpiState) hostOf(peer int64, dst netip.Addr, now time.Time, keys ...dpi.Key) (host, proto string) {
	for _, k := range keys {
		if h, ok := d.hits[k]; ok {
			host, proto = h.Host, h.Proto
			break
		}
	}
	if host != "" && host != "cloudflare-ech.com" { // ECH: der echte Name ist verschlüsselt, das DNS kennt ihn
		return host, proto
	}
	for _, p := range []int64{peer, 0} {
		if r, ok := d.names[dpiNameKey{p, dst.Unmap()}]; ok && now.Before(r.exp) && r.name != "cloudflare-ech.com" {
			return r.name, proto
		}
	}
	return host, proto
}

// ---------- Schleife ----------

// RunDPI: Hintergrunddienst; folgt der Einstellung dpi_enabled ohne Neustart.
func (e *Engine) RunDPI(stop <-chan struct{}) {
	d := &e.dpi
	d.mu.Lock()
	d.init()
	d.mu.Unlock()
	var capStop chan struct{}
	var pruned, flushed, setup time.Time
	off := func() {
		e.flushDPI()
		d.on.Store(false)
		proxy.TrackFlows(false)
		if capStop != nil {
			close(capStop)
			capStop = nil
		}
		if !e.Sys.DryRun() {
			_, _ = e.Sys.Run("nft", "delete", "table", "inet", dpiTable)
		}
	}
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			if d.on.Load() {
				e.pollDPI(time.Now())
				off()
			}
			return
		case <-d.kick:
		case <-t.C:
		}
		now := time.Now()
		wait := dpiSlow
		if on := e.Setting("dpi_enabled") == "1"; !on {
			if d.on.Load() {
				off()
				d.mu.Lock()
				d.init()
				d.mu.Unlock()
			}
			wait = 5 * time.Second
		} else {
			if !d.on.Load() {
				d.on.Store(true)
				proxy.TrackFlows(true)
				setup = time.Time{}
				if !e.Sys.DryRun() {
					capStop = make(chan struct{})
					go e.captureDPI(capStop)
				}
			}
			if now.Sub(setup) > 10*time.Minute { // übersteht auch ein fremdes „nft flush ruleset“
				setup = now
				e.setupDPI()
			}
			e.pollDPI(now)
			if now.Sub(flushed) >= time.Minute {
				flushed = now
				e.flushDPI()
			}
			d.mu.Lock()
			if now.Sub(d.watched) < 15*time.Second {
				wait = dpiFast
			}
			d.mu.Unlock()
		}
		if now.Sub(pruned) > time.Hour { // auch wenn die Analyse aus ist: Altes läuft trotzdem ab
			pruned = now
			_ = e.St.PruneDPI(now.AddDate(0, 0, -atoi(e.Setting("dpi_days"), 30)).Unix())
		}
		t.Reset(wait)
	}
}

func (e *Engine) captureDPI(stop chan struct{}) {
	for {
		e.dpi.setErr("capture", nil)
		err := dpi.Capture(stop, e.dpi.hit)
		if err == nil {
			return
		}
		e.dpi.setErr("capture", err)
		select {
		case <-stop:
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (e *Engine) setupDPI() {
	if e.Sys.DryRun() {
		return
	}
	_, err := e.Sys.Run("sysctl", "-qw", dpiAcct+"=1")
	if err != nil {
		err = fmt.Errorf("Verbindungszähler lassen sich nicht einschalten (%s): %w", dpiAcct, err)
	}
	e.dpi.setErr("acct", err)
	_, err = e.Sys.RunInput(dpiNft, "nft", "-f", "-")
	if err != nil {
		err = fmt.Errorf("Zuordnung der VLESS-Nutzer (nftables): %w", err)
	}
	e.dpi.setErr("nft", err)
}

// ---------- Auswerten ----------

// dpiWho ordnet Tunneladressen den Zugängen zu.
type dpiWho struct {
	one  map[netip.Addr]int64
	nets []struct {
		p    netip.Prefix
		peer int64
	}
	user  map[int64]int64 // Zugang → Nutzer
	vless map[int64]int64 // Nutzer → einziger VLESS-Zugang (0 = mehrere)
	skip  map[int64]bool
}

func (w *dpiWho) peer(a netip.Addr) int64 {
	if id, ok := w.one[a]; ok {
		return id
	}
	for _, n := range w.nets {
		if n.p.Contains(a) {
			return n.peer
		}
	}
	return 0
}

func (e *Engine) dpiWho(env *proto.Env, snap *Snapshot) *dpiWho {
	w := &dpiWho{one: map[netip.Addr]int64{}, user: map[int64]int64{}, vless: map[int64]int64{}, skip: map[int64]bool{}}
	for id, pb := range snap.Peers {
		w.user[id] = pb.User.ID
	}
	for _, f := range strings.Split(e.Setting("dpi_skip"), ",") {
		if n, err := strconv.ParseInt(f, 10, 64); err == nil {
			w.skip[n] = true
		}
	}
	for _, d := range proto.All() {
		f, ok := d.(proto.Forwarder)
		for _, sb := range snap.ByProto[d.Info().ID] {
			if d.Info().ID == "vless" {
				for _, pb := range sb.Peers {
					if _, dup := w.vless[pb.User.ID]; dup {
						w.vless[pb.User.ID] = 0
					} else {
						w.vless[pb.User.ID] = pb.Peer.ID
					}
				}
			}
			if !ok || !sb.Server.Enabled {
				continue
			}
			for id, ps := range f.Sources(env, sb) {
				for _, p := range ps {
					if p.IsSingleIP() {
						w.one[p.Addr().Unmap()] = id
					} else if p.Bits() > 0 {
						w.nets = append(w.nets, struct {
							p    netip.Prefix
							peer int64
						}{p.Masked(), id})
					}
				}
			}
		}
	}
	sort.SliceStable(w.nets, func(i, j int) bool { return w.nets[i].p.Bits() > w.nets[j].p.Bits() })
	return w
}

// pollDPI: Stand aller Verbindungen lesen und den Zuwachs verbuchen.
func (e *Engine) pollDPI(now time.Time) {
	if e.Sys.DryRun() {
		e.demoDPI(now)
		return
	}
	snap, err := e.Snapshot()
	if err != nil {
		e.dpi.setErr("poll", err)
		return
	}
	var flows []dpi.Flow
	var fail error
	for _, fam := range []string{"ipv4", "ipv6"} {
		out, err := e.Sys.Run("conntrack", "-L", "-f", fam)
		if err != nil && !strings.Contains(err.Error(), "flow entries") {
			fail = fmt.Errorf("Verbindungen lesen: %w", err)
			continue
		}
		flows = append(flows, dpi.ParseConntrack(out)...)
	}
	e.dpi.setErr("poll", fail)
	if fail != nil && len(flows) == 0 {
		return // sonst gälten alle Verbindungen als beendet und zählten danach doppelt
	}
	env := e.Env()
	var streams []proto.Stream
	var serr error
	for _, d := range proto.All() {
		if s, ok := d.(proto.Streamer); ok && len(snap.ByProto[d.Info().ID]) > 0 {
			st, err := s.Streams(env, snap.ByProto[d.Info().ID])
			if err != nil {
				serr = err
			}
			streams = append(streams, st...)
		}
	}
	e.dpi.setErr("streams", serr)
	e.applyDPI(now, e.dpiWho(env, snap), flows, streams, e.Exits.ExitSlots(), e.Setting("dpi_hosts") != "0")
}

// applyDPI verbucht einen Stand (getrennt vom Lesen, für Tests).
func (e *Engine) applyDPI(now time.Time, who *dpiWho, flows []dpi.Flow, streams []proto.Stream, slots map[int]int64, hosts bool) {
	d := &e.dpi
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gen++
	first := d.last.IsZero() // was schon vor dem Start lief, zählt erst ab jetzt
	dt := now.Sub(d.last).Seconds()
	d.last = now
	marks := map[dpi.Key]uint32{}
	noAcct := len(flows) > 0
	for i := range flows {
		f := &flows[i]
		noAcct = noAcct && !f.Acct
		src := f.Key.Src.Addr().Unmap()
		peer := who.peer(src)
		user := who.user[peer]
		if peer == 0 {
			low := int64(f.Mark & 0xffffff)
			if low <= proto.MarkBase {
				marks[f.Key] = f.Mark
				continue
			}
			user = low - proto.MarkBase
			var known bool
			if peer, known = who.vless[user]; !known {
				continue
			}
		}
		if who.skip[user] {
			continue
		}
		fl := d.track(fmt.Sprintf("%d %s %s", f.Key.Proto, f.Key.Src, f.Key.Dst), now, first, f.Up, f.Down)
		if fl == nil {
			continue
		}
		dst := f.Key.Dst.Addr().Unmap()
		fl.User, fl.Peer, fl.key, fl.Exit = user, peer, f.Key, exits.ExitOfMark(slots, f.Mark)
		if fl.Host == "" {
			host, hit := d.hostOf(peer, dst, now, f.Key, f.Nat)
			if fl.Host = host; hit != "" { // der Mitschnitt vergisst nach zwei Minuten, die Verbindung nicht
				fl.hit = hit
			}
			fl.App, fl.Proto = dpi.Classify(f.Key, fl.Host, fl.hit)
			if who.peer(dst) != 0 && fl.Proto != "dns" {
				fl.App = "intern"
			}
			if fl.CC = ""; !dst.IsPrivate() {
				fl.CC = e.countryOf(dst)
			}
		}
		d.count(fl, f.Up, f.Down, dt, hosts)
	}
	for i := range streams {
		s := &streams[i]
		user := who.user[s.Peer]
		if user == 0 || who.skip[user] {
			continue
		}
		fl := d.track(s.ID, now, first, s.Up, s.Down)
		if fl == nil {
			continue
		}
		dst := s.Remote.Addr()
		host := dpi.CleanHost(s.Host)
		if a, err := netip.ParseAddr(s.Host); err == nil && !dst.IsValid() {
			dst = a.Unmap()
		}
		fl.User, fl.Peer = user, s.Peer
		fl.key = dpi.Key{Proto: dpi.TCP, Src: s.Local, Dst: netip.AddrPortFrom(dst, s.Port)}
		if s.Local.IsValid() {
			fl.Exit = exits.ExitOfMark(slots, marks[dpi.Key{Proto: dpi.TCP, Src: s.Local, Dst: s.Remote}])
		} else {
			fl.Exit = -1 // Hysteria2 sagt nicht, welchen Weg es genommen hat
		}
		if fl.Host == "" {
			var hit string
			if dst.IsValid() {
				var h string
				if h, hit = d.hostOf(s.Peer, dst, now, fl.key); host == "" {
					host = h
				}
				if !dst.IsPrivate() {
					fl.CC = e.countryOf(dst)
				}
			}
			fl.Host = host
			fl.App, fl.Proto = dpi.Classify(fl.key, host, hit)
		}
		d.count(fl, s.Up, s.Down, dt, hosts)
	}
	for k, fl := range d.flows {
		if fl.seen != d.gen {
			delete(d.flows, k)
		}
	}
	for k, h := range d.hits {
		if now.Sub(h.at) > dpiHitKeep {
			delete(d.hits, k)
		}
	}
	if noAcct {
		d.errs["count"] = "conntrack liefert keine Mengen (" + dpiAcct + " ist aus)"
	} else {
		delete(d.errs, "count")
	}
}

// track holt oder legt eine Verbindung an; nil = nur den Ausgangsstand gemerkt.
func (d *dpiState) track(id string, now time.Time, base bool, up, down int64) *DPIFlow {
	fl := d.flows[id]
	if fl != nil && (up < fl.rawUp || down < fl.rawDown) {
		fl = nil // gleiche Ports, neue Verbindung
	}
	if fl == nil {
		fl = &DPIFlow{ID: id, Since: now.Unix(), sinceTime: now}
		d.flows[id] = fl
		if base {
			fl.rawUp, fl.rawDown, fl.Up, fl.Down, fl.sinceTime = up, down, up, down, time.Time{}
		}
	}
	fl.seen = d.gen
	if base {
		return nil
	}
	return fl
}

// count verbucht den Zuwachs einer Verbindung.
func (d *dpiState) count(fl *DPIFlow, up, down int64, dt float64, hosts bool) {
	du, dn := up-fl.rawUp, down-fl.rawDown
	fresh := fl.sinceTime.Equal(d.last)
	fl.rawUp, fl.rawDown, fl.Up, fl.Down = up, down, up, down
	fl.IP, fl.Port = "", fl.key.Dst.Port()
	if fl.key.Dst.Addr().IsValid() {
		fl.IP = fl.key.Dst.Addr().Unmap().String()
	}
	fl.RateUp, fl.RateDown = 0, 0
	if dt > 0 {
		fl.RateUp, fl.RateDown = float64(du)/dt, float64(dn)/dt
	}
	if du+dn == 0 && !fresh {
		return
	}
	fl.Last = d.last.Unix()
	hour := d.last.Unix() / 3600
	if hour != d.aggHour {
		d.aggHour = hour
		clear(d.hosts)
	}
	host := ""
	if hosts {
		if host = dpi.Site(fl.Host); host == "" && fl.App != "bittorrent" { // Tauschbörsen: Tausende fremde Adressen
			host = fl.IP
		}
		who := fl.Peer
		if who == 0 {
			who = -fl.User
		}
		m := d.hosts[who]
		if m == nil {
			m = map[string]bool{}
			d.hosts[who] = m
		}
		if !m[host] {
			if len(m) >= dpiMaxHosts {
				host = dpiMoreHost
			} else {
				m[host] = true
			}
		}
	}
	k := store.DPIKey{User: fl.User, Peer: fl.Peer, App: fl.App, Host: host, Proto: fl.Proto, CC: fl.CC, Exit: fl.Exit}
	v := d.agg[k]
	if v == nil {
		v = &store.DPIVal{}
		d.agg[k] = v
	}
	n := store.DPIVal{Up: du, Down: dn}
	if fresh {
		n.Conns = 1
	}
	v.Add(n)
}

func (e *Engine) flushDPI() {
	d := &e.dpi
	d.mu.Lock()
	rows, at := d.agg, d.last
	d.agg = map[store.DPIKey]*store.DPIVal{}
	d.mu.Unlock()
	if len(rows) == 0 {
		return
	}
	err := e.St.AddDPI(at.Unix(), rows)
	if err != nil {
		err = fmt.Errorf("speichern: %w", err)
	}
	d.setErr("store", err)
}

// ---------- Oberfläche ----------

// DPIState: Zustand der Verkehrsanalyse.
func (e *Engine) DPIState() DPIState {
	d := &e.dpi
	st := DPIState{Enabled: e.Setting("dpi_enabled") == "1", Hosts: e.Setting("dpi_hosts") != "0", Days: atoi(e.Setting("dpi_days"), 30), Since: e.St.DPISince()}
	d.mu.Lock()
	defer d.mu.Unlock()
	st.Running = d.on.Load() && !d.last.IsZero()
	var errs []string
	for _, v := range d.errs {
		errs = append(errs, v)
	}
	sort.Strings(errs)
	st.Err = strings.Join(errs, " · ")
	return st
}

// KickDPI: Einstellung geändert → sofort beachten.
func (e *Engine) KickDPI() {
	select {
	case e.dpi.kick <- struct{}{}:
	default:
	}
}

// DPILive: laufende Verbindungen, schnellste zuerst; total = alle, auch nicht gelieferte.
func (e *Engine) DPILive(user, peer int64) (out []DPIFlow, total int) {
	hosts := e.Setting("dpi_hosts") != "0"
	d := &e.dpi
	d.mu.Lock()
	first := time.Since(d.watched) > 15*time.Second
	d.watched = time.Now()
	out = []DPIFlow{}
	for _, fl := range d.flows {
		if fl.User == 0 || (user != 0 && fl.User != user) || (peer != 0 && fl.Peer != peer) {
			continue
		}
		f := *fl
		if !hosts {
			f.Host, f.IP, f.ID = "", "", strconv.Itoa(len(out))
		}
		out = append(out, f)
	}
	d.mu.Unlock()
	if first {
		e.KickDPI()
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].RateUp+out[i].RateDown, out[j].RateUp+out[j].RateDown; a != b {
			return a > b
		}
		if a, b := out[i].Up+out[i].Down, out[j].Up+out[j].Down; a != b {
			return a > b
		}
		return out[i].ID < out[j].ID
	})
	total = len(out)
	return out[:min(total, dpiMaxLive)], total
}

// ResetDPI: alle Aufzeichnungen löschen (user ≠ 0: nur dieses Nutzers).
func (e *Engine) ResetDPI(user int64) error {
	d := &e.dpi
	d.mu.Lock()
	for k := range d.agg {
		if user == 0 || k.User == user {
			delete(d.agg, k)
		}
	}
	d.mu.Unlock()
	if user != 0 {
		return e.St.ForgetDPI(user)
	}
	return e.St.PruneDPI(0)
}
