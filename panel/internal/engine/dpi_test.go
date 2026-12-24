package engine

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"vpnpanel/internal/dpi"
	"vpnpanel/internal/proto"
	"vpnpanel/internal/store"
)

func dpiEngine(t *testing.T) (*Engine, *dpiWho) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &Engine{St: st, Cfg: Config{DataDir: t.TempDir()}}
	e.dpi.init()
	e.dpi.on.Store(true)
	return e, &dpiWho{one: map[netip.Addr]int64{netip.MustParseAddr("10.8.0.2"): 1, netip.MustParseAddr("10.8.0.3"): 2},
		user: map[int64]int64{1: 10, 2: 20, 3: 30}, vless: map[int64]int64{30: 3, 40: 0}, skip: map[int64]bool{20: true}}
}

func dk(src, dst string) dpi.Key {
	return dpi.Key{Proto: dpi.TCP, Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst)}
}

func TestDPICount(t *testing.T) {
	e, who := dpiEngine(t)
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	slots := map[int]int64{1: 77}
	old := dpi.Flow{Key: dk("10.8.0.2:1", "1.2.3.4:443"), Up: 1000, Down: 9000, Acct: true}
	e.applyDPI(t0, who, []dpi.Flow{old}, nil, slots, true) // Bestand vor dem Start zählt nicht
	e.dpi.hit(dk("10.8.0.2:2", "5.6.7.8:443"), dpi.Hit{Proto: "tls", Host: "rr1---sn-abc.googlevideo.com"})
	e.dpi.hit(dk("51.77.0.1:900", "5.6.7.9:443"), dpi.Hit{Proto: "quic", Host: "www.netflix.com"}) // hinter der NAT gesehen
	old.Up, old.Down = 1100, 9500
	flows := []dpi.Flow{old,
		{Key: dk("10.8.0.2:2", "5.6.7.8:443"), Up: 10, Down: 200, Mark: 65 << 24, Acct: true},
		{Key: dk("10.8.0.3:2", "5.6.7.8:443"), Up: 10, Down: 200, Acct: true}, // ausgenommener Nutzer
		{Key: dk("10.10.10.3:9", "5.6.7.9:443"), Nat: dk("51.77.0.1:900", "5.6.7.9:443"), Up: 5, Down: 50, Mark: 65<<24 | proto.MarkBase + 30, Acct: true},
		{Key: dk("10.10.10.3:10", "9.9.9.9:443"), Up: 5, Down: 50, Mark: proto.MarkBase + 40, Acct: true},
		{Key: dk("10.10.10.3:11", "9.9.9.9:443"), Up: 5, Down: 50, Acct: true}, // Server selbst
		{Key: dk("10.10.10.3:12", "8.8.4.4:443"), Up: 5, Down: 50, Mark: 65 << 24, Acct: true}}
	streams := []proto.Stream{{ID: "px1", Peer: 1, Host: "Mail.Google.com", Port: 443, Local: netip.MustParseAddrPort("10.10.10.3:12"),
		Remote: netip.MustParseAddrPort("8.8.4.4:443"), Up: 7, Down: 70}, {ID: "hy1/1/1", Peer: 1, Host: "claude.ai", Port: 443, Up: 1, Down: 2}}
	e.applyDPI(t0.Add(10*time.Second), who, flows, streams, slots, true)
	// gleiche Ports, kleinere Zähler = neue Verbindung
	flows[1].Up, flows[1].Down = 3, 30
	e.applyDPI(t0.Add(20*time.Second), who, flows[:2], nil, slots, true)
	e.flushDPI()
	got, err := e.St.DPISum(store.DPIFilter{Since: t0.Unix(), Until: t0.Unix() + 3600})
	if err != nil {
		t.Fatal(err)
	}
	want := map[store.DPIKey]store.DPIVal{
		{User: 10, Peer: 1, App: "", Host: "1.2.3.4", Proto: "tls"}:                          {Up: 100, Down: 500},
		{User: 10, Peer: 1, App: "youtube", Host: "googlevideo.com", Proto: "tls", Exit: 77}: {Up: 13, Down: 230, Conns: 2},
		{User: 30, Peer: 3, App: "netflix", Host: "netflix.com", Proto: "quic", Exit: 77}:    {Up: 5, Down: 50, Conns: 1},
		{User: 40, Peer: 0, App: "", Host: "9.9.9.9", Proto: "tls"}:                          {Up: 5, Down: 50, Conns: 1},
		{User: 10, Peer: 1, App: "gmail", Host: "mail.google.com", Proto: "tls", Exit: 77}:   {Up: 7, Down: 70, Conns: 1},
		{User: 10, Peer: 1, App: "claude", Host: "claude.ai", Proto: "tls", Exit: -1}:        {Up: 1, Down: 2, Conns: 1},
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%+v: %+v, erwartet %+v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d Zeilen, erwartet %d: %+v", len(got), len(want), got)
	}
	if live, n := e.DPILive(10, 0); n != 2 || len(live) != 2 {
		t.Errorf("live: %d", n)
	}
	if err := e.ResetDPI(10); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.St.DPISum(store.DPIFilter{Until: t0.Unix() + 3600}); len(got) != 2 {
		t.Errorf("nach dem Löschen: %+v", got)
	}
}

func TestDPIHostsOff(t *testing.T) {
	e, who := dpiEngine(t)
	t0 := time.Now()
	e.applyDPI(t0, who, nil, nil, nil, false)
	e.dpi.hit(dk("10.8.0.2:2", "5.6.7.8:443"), dpi.Hit{Proto: "tls", Host: "www.netflix.com"})
	e.applyDPI(t0.Add(time.Second), who, []dpi.Flow{{Key: dk("10.8.0.2:2", "5.6.7.8:443"), Up: 1, Down: 1}}, nil, nil, false)
	if e.dpi.errs["count"] == "" {
		t.Error("fehlende Zähler nicht gemeldet")
	}
	for k := range e.dpi.agg {
		if k.Host != "" || k.App != "netflix" {
			t.Errorf("%+v", k)
		}
	}
	_ = e.St.SetSetting("dpi_hosts", "0")
	if l, _ := e.DPILive(0, 0); len(l) != 1 || l[0].Host != "" || l[0].IP != "" || l[0].ID != "0" {
		t.Errorf("%+v", l)
	}
}

func TestDPISettings(t *testing.T) {
	for _, c := range [][3]string{{"dpi_skip", "3, 4 5", "3,4,5"}, {"dpi_days", "0", ""}, {"dpi_skip", "x", ""}, {"dpi_enabled", "1", "1"}} {
		if v, err := ValidateSetting(c[0], c[1]); v != c[2] || (err != nil) != (c[2] == "") {
			t.Errorf("%v: %q %v", c, v, err)
		}
	}
}
