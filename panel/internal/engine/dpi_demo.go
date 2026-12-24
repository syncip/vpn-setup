package engine

// Ausgedachte Verkehrsanalyse für den Testmodus (-dev -demo).

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"time"

	"vpnpanel/internal/dpi"
	"vpnpanel/internal/store"
)

var demoTargets = []struct {
	host, ip, cc, proto string
	mb                  float64 // Größenordnung je Stunde
}{
	{"rr3---sn-4g5e.googlevideo.com", "142.250.185.110", "US", "quic", 420}, {"www.youtube.com", "142.250.185.78", "US", "quic", 9},
	{"ipv4-c012-fra002-ix.nflxvideo.net", "45.57.40.1", "US", "tls", 610}, {"www.netflix.com", "52.31.48.193", "IE", "tls", 4},
	{"scontent-fra5-1.cdninstagram.com", "157.240.252.63", "IE", "quic", 95}, {"v16-webapp.tiktokcdn-eu.com", "23.55.161.10", "NL", "tls", 160},
	{"mmg.whatsapp.net", "157.240.252.60", "IE", "tls", 22}, {"audio-fa.scdn.co", "151.101.2.248", "US", "tls", 31},
	{"claude.ai", "160.79.104.10", "US", "tls", 3}, {"mail.google.com", "142.250.185.69", "US", "quic", 5},
	{"www.heise.de", "193.99.144.85", "DE", "tls", 6}, {"www.tagesschau.de", "104.75.88.1", "DE", "tls", 7},
	{"gateway.discord.gg", "162.159.135.234", "US", "tls", 8}, {"cache1-fra2.steamcontent.com", "155.133.248.40", "DE", "tls", 240},
	{"swcdn.apple.com", "17.253.55.202", "US", "tls", 60}, {"www.googletagmanager.com", "142.250.185.200", "US", "quic", 1},
	{"github.com", "140.82.121.4", "US", "tls", 6}, {"www.amazon.de", "52.94.216.48", "DE", "tls", 9},
	{"shop.example.org", "198.51.100.20", "NL", "tls", 4}, {"", "149.154.167.50", "GB", "tcp", 14}, {"", "203.0.113.77", "JP", "udp", 2},
	{"", "91.190.10.20", "SE", "bittorrent", 85}, {"", "10.8.0.1", "", "dns", 0.3},
}

func (e *Engine) demoFlow(r *rand.Rand, snap *Snapshot, peer int64, exitIDs []int64) *DPIFlow {
	t := demoTargets[r.IntN(len(demoTargets))]
	port := uint16(443)
	switch t.proto {
	case "dns":
		port = 53
	case "bittorrent":
		port = 51413
	}
	k := dpi.Key{Proto: dpi.TCP, Dst: netip.AddrPortFrom(netip.MustParseAddr(t.ip), port)}
	hit := t.proto
	if hit == "tcp" || hit == "udp" {
		hit = ""
	}
	fl := &DPIFlow{User: snap.Peers[peer].User.ID, Peer: peer, Host: t.host, IP: t.ip, Port: port, CC: t.cc, key: k}
	fl.App, fl.Proto = dpi.Classify(k, t.host, hit)
	if n := len(exitIDs); n > 0 && peer%3 != 0 {
		fl.Exit = exitIDs[int(peer)%n]
	}
	return fl
}

func (e *Engine) demoIDs(snap *Snapshot) (peers, ex []int64) {
	for id := range snap.Peers {
		peers = append(peers, id)
	}
	sortInt64(peers)
	objs, _ := e.St.Objects("exit")
	for _, o := range objs {
		if len(ex) < 3 {
			ex = append(ex, o.ID)
		}
	}
	return
}

func sortInt64(s []int64) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// SeedDemoDPI: zwei Wochen Verlauf, einmalig.
func (e *Engine) SeedDemoDPI() {
	if !e.Sys.DryRun() || e.St.DPISince() != 0 {
		return
	}
	snap, err := e.Snapshot()
	if err != nil {
		return
	}
	_ = e.St.SetSetting("dpi_enabled", "1")
	r := rand.New(rand.NewPCG(7, 11))
	peers, ex := e.demoIDs(snap)
	now := time.Now()
	for h := 0; h < 14*24; h++ {
		ts := now.Add(-time.Duration(h) * time.Hour)
		busy := 0.25
		if c := ts.Hour(); c >= 18 {
			busy = 1
		} else if c >= 8 {
			busy = 0.5
		}
		rows := map[store.DPIKey]*store.DPIVal{}
		for i, p := range peers {
			if r.Float64() > busy*0.8 {
				continue
			}
			for n := 0; n < 3+r.IntN(5); n++ {
				fl := e.demoFlow(r, snap, p, ex)
				mb := 1.0
				for _, t := range demoTargets {
					if t.ip == fl.IP {
						mb = t.mb
					}
				}
				host := dpi.Site(fl.Host)
				if host == "" && fl.App != "bittorrent" {
					host = fl.IP
				}
				down := int64(mb * 25e4 * (0.2 + r.Float64()) / float64(1+i%5))
				k := store.DPIKey{User: fl.User, Peer: p, App: fl.App, Host: host, Proto: fl.Proto, CC: fl.CC, Exit: fl.Exit}
				rows[k] = &store.DPIVal{Up: down / 14, Down: down, Conns: int64(1 + r.IntN(12))}
			}
		}
		_ = e.St.AddDPI(ts.Unix(), rows)
	}
}

// demoDPI: laufende Verbindungen mit wechselndem Tempo (ohne sie zu speichern).
func (e *Engine) demoDPI(now time.Time) {
	snap, err := e.Snapshot()
	if err != nil {
		return
	}
	peers, ex := e.demoIDs(snap)
	d := &e.dpi
	d.mu.Lock()
	defer d.mu.Unlock()
	dt := now.Sub(d.last).Seconds()
	d.last = now
	r := rand.New(rand.NewPCG(uint64(now.UnixNano()), 1))
	for id, fl := range d.flows {
		if r.Float64() < 0.05 || snap.Peers[fl.Peer] == nil {
			delete(d.flows, id)
		}
	}
	for len(peers) > 0 && len(d.flows) < 45 {
		d.gen++
		fl := e.demoFlow(r, snap, peers[r.IntN(min(len(peers), 18))], ex)
		fl.ID, fl.Since = fmt.Sprintf("demo%d", d.gen), now.Unix()-int64(r.IntN(600))
		d.flows[fl.ID] = fl
	}
	for _, fl := range d.flows {
		fl.RateDown, fl.RateUp = 0, 0
		if r.IntN(3) > 0 {
			fl.RateDown = r.ExpFloat64() * 300e3
			fl.RateUp = fl.RateDown / 15
			fl.Last = now.Unix()
		}
		if dt < 60 {
			fl.Down += int64(fl.RateDown * dt)
			fl.Up += int64(fl.RateUp * dt)
		}
	}
}
