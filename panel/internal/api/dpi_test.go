package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnpanel/internal/engine"
	"vpnpanel/internal/proto"
	"vpnpanel/internal/store"
	"vpnpanel/internal/system"
)

// Verkehrsanalyse über HTTP: Summen, Filter, Flussbild, Löschen; Einschalten markiert VLESS-Nutzer in Xray.
func TestDPIAPI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_ = st.SetSetting("server_host", "vpn.example.org")
	e := engine.New(st, &system.Dry{Root: filepath.Join(dir, "root")}, engine.Config{PanelBackend: "127.0.0.1:8480", DataDir: dir})
	c := &client{t: t, h: New(e, nil, false, "test").Handler()}
	if code, _ := c.do("GET", "/api/dpi", nil); code != 401 {
		t.Fatalf("ohne Anmeldung: %d", code)
	}
	h, _ := HashPassword("geheimes-passwort-1")
	_ = st.SaveAdmin(&store.Admin{Username: "admin", PassHash: h})
	c.do("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "geheimes-passwort-1"})

	srv := &store.Server{Name: "VLESS", Protocol: "vless", Enabled: true, Settings: store.M{}, State: store.M{}}
	if err := e.InitServer(srv); err != nil {
		t.Fatal(err)
	}
	_ = st.SaveServer(srv)
	var us []*store.User
	var ps []*store.Peer
	for _, n := range []string{"anna", "ben"} {
		u := &store.User{Name: n, Enabled: true, SubToken: proto.RandHex(16)}
		_ = st.SaveUser(u)
		p := &store.Peer{UserID: u.ID, ServerID: srv.ID, Name: n + "-handy", Kind: "client", Enabled: true, Settings: store.M{}}
		if err := e.InitPeer(srv, p); err != nil {
			t.Fatal(err)
		}
		_ = st.SavePeer(p)
		us, ps = append(us, u), append(ps, p)
	}

	xray := func() string {
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "root/usr/local/etc/xray/config.json"))
		return strings.Join(strings.Fields(string(b)), "")
	}
	mark := func(u *store.User) string { return fmt.Sprintf(`"mark":%d`, proto.MarkBase+u.ID) }
	if x := xray(); strings.Contains(x, mark(us[0])) {
		t.Error("aus: Xray darf nicht markieren")
	}
	if code, b := c.do("PUT", "/api/settings", map[string]string{"dpi_enabled": "1"}); code != 200 {
		t.Fatalf("Einschalten: %d %s", code, b)
	}
	if x := xray(); !strings.Contains(x, mark(us[0])) || !strings.Contains(x, mark(us[1])) {
		t.Errorf("ein: Markierung je Nutzer fehlt in Xray: %s", x)
	}

	now := time.Now().Unix()
	k := func(i int, app, host, cc string, exit int64) store.DPIKey {
		return store.DPIKey{User: us[i].ID, Peer: ps[i].ID, App: app, Host: host, Proto: "tls", CC: cc, Exit: exit}
	}
	if err := st.AddDPI(now, map[store.DPIKey]*store.DPIVal{
		k(0, "netflix", "nflxvideo.net", "US", 0): {Up: 10, Down: 990, Conns: 2},
		k(0, "github", "github.com", "US", -1):    {Up: 50, Down: 50, Conns: 1},
		k(1, "netflix", "nflxvideo.net", "NL", 0): {Up: 0, Down: 300, Conns: 1},
		k(1, "", "203.0.113.9", "", 0):            {Up: 1, Down: 1, Conns: 1},
	}); err != nil {
		t.Fatal(err)
	}
	type row struct {
		Key, Name, Sub, Cat string
		N                   int
		Up, Down, Conns     int64
	}
	type resp struct {
		Users, Devices, Apps, Hosts, Countries, Exits []row
		Total                                         store.DPIVal
		Series                                        []struct {
			T    int64
			Cat  string
			Down int64
		}
		Flow struct {
			Nodes []sankeyNode
			Links []sankeyLink
		}
		State struct{ Enabled bool }
	}
	get := func(q string) (r resp) {
		t.Helper()
		code, b := c.do("GET", fmt.Sprintf("/api/dpi?from=%d&to=%d&grain=hour%s", now-7200, now+3600, q), nil)
		if code != 200 {
			t.Fatalf("%s: %d %s", q, code, b)
		}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := get("")
	if r.Total.Up+r.Total.Down != 1402 || r.Total.Conns != 5 || !r.State.Enabled {
		t.Errorf("Summe: %+v", r.Total)
	}
	if r.Apps[0].Name != "Netflix" || r.Apps[0].Down != 1290 || r.Apps[0].N != 2 || r.Apps[0].Cat != "video" {
		t.Errorf("Anwendungen: %+v", r.Apps)
	}
	if r.Users[0].Name != "anna" || r.Devices[0].Sub != "anna · VLESS" || len(r.Hosts) != 3 || len(r.Exits) != 2 {
		t.Errorf("Namen: %+v %+v", r.Users, r.Devices)
	}
	// Flussbild: In jeder Spalte steht die ganze Menge, und jeder Block bekommt so viel, wie er weitergibt
	col, in, out := [4]int64{}, map[string]int64{}, map[string]int64{}
	for _, l := range r.Flow.Links {
		out[l.From] += l.V
		in[l.To] += l.V
	}
	for _, n := range r.Flow.Nodes {
		col[n.Col] += n.V
		if n.Col > 0 && in[n.ID] != n.V || n.Col < 3 && out[n.ID] != n.V {
			t.Errorf("Flussbild geht nicht auf: %+v ein %d aus %d", n, in[n.ID], out[n.ID])
		}
	}
	if col != [4]int64{1402, 1402, 1402, 1402} {
		t.Errorf("Spalten: %v", col)
	}
	for q, want := range map[string]int64{
		fmt.Sprintf("&user=%d", us[1].ID): 302, fmt.Sprintf("&peer=%d", ps[0].ID): 1100,
		"&app=netflix": 1300, "&app=": 2, "&cat=video": 1300, "&cat=gibtsnicht": 0, "&host=github.com": 100,
		"&cc=NL": 300, "&exit=-1": 100, "&exit=0": 1302, "&proto=quic": 0, "&app=netflix&cc=US": 1000,
	} {
		if r := get(q); r.Total.Up+r.Total.Down != want {
			t.Errorf("%s: %d, erwartet %d", q, r.Total.Up+r.Total.Down, want)
		}
	}
	if code, _ := c.do("GET", "/api/dpi?exit=x", nil); code != 400 {
		t.Errorf("ungültiger Ausgang: %d", code)
	}
	if code, b := c.do("GET", "/api/dpi/live", nil); code != 200 || !strings.Contains(string(b), `"flows":[`) {
		t.Errorf("live: %d %s", code, b)
	}
	c.do("POST", "/api/dpi/reset", map[string]int64{"user": us[0].ID})
	if r := get(""); r.Total.Up+r.Total.Down != 302 {
		t.Errorf("nur Anna löschen: %+v", r.Total)
	}
	c.do("POST", "/api/dpi/reset", map[string]int64{"user": 0})
	if r := get(""); r.Total.Conns != 0 || r.Flow.Nodes == nil {
		t.Errorf("alles löschen: %+v", r)
	}
}
