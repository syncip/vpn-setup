package api

// Verkehrsanalyse (engine/dpi.go): Auswertung nach Gerät, Anwendung, Ziel, Protokoll, Land und Ausgang.

import (
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"vpnpanel/internal/dpi"
	"vpnpanel/internal/engine"
	"vpnpanel/internal/store"
)

type dpiRow struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	Sub  string `json:"sub,omitempty"`
	Cat  string `json:"cat,omitempty"`
	App  string `json:"app,omitempty"` // Ziele: Anwendung mit dem meisten Verkehr
	N    int    `json:"n,omitempty"`   // Anwendungen: verschiedene Ziele, Ziele: verschiedene Geräte
	store.DPIVal
}

type dpiGroup struct {
	m map[string]*dpiRow
	n map[string]map[string]bool
}

func newDPIGroup() *dpiGroup {
	return &dpiGroup{map[string]*dpiRow{}, map[string]map[string]bool{}}
}

func (g *dpiGroup) add(key, distinct string, v store.DPIVal) *dpiRow {
	r := g.m[key]
	if r == nil {
		r = &dpiRow{Key: key, Name: key}
		g.m[key] = r
	}
	r.Add(v)
	if distinct != "" {
		if g.n[key] == nil {
			g.n[key] = map[string]bool{}
		}
		g.n[key][distinct] = true
	}
	return r
}

// top: größte zuerst, höchstens limit; n = Anzahl aller.
func (g *dpiGroup) top(limit int) (rows []*dpiRow, n int) {
	rows = make([]*dpiRow, 0, len(g.m))
	for k, r := range g.m {
		r.N = len(g.n[k])
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if a, b := rows[i].Up+rows[i].Down, rows[j].Up+rows[j].Down; a != b {
			return a > b
		}
		return rows[i].Key < rows[j].Key
	})
	n = len(rows)
	return rows[:min(n, limit)], n
}

// dpiNames: Namen zu Nutzern, Zugängen und Ausgängen.
type dpiNames struct {
	user map[int64]string
	peer map[int64][2]string // Name, Server
	exit map[int64]string
}

func (a *API) dpiNames() (*dpiNames, error) {
	snap, err := a.E.Snapshot()
	if err != nil {
		return nil, err
	}
	n := &dpiNames{map[int64]string{}, map[int64][2]string{}, map[int64]string{0: "direkt", -1: "Weg unbekannt"}}
	srv := map[int64]string{}
	for _, sb := range snap.Servers {
		srv[sb.Server.ID] = sb.Server.Name
	}
	for id, u := range snap.Users {
		n.user[id] = u.Name
	}
	for id, pb := range snap.Peers {
		n.peer[id] = [2]string{pb.Peer.Name, srv[pb.Peer.ServerID]}
	}
	objs, err := a.St.Objects("exit")
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		n.exit[o.ID] = o.Name
	}
	return n, nil
}

func (n *dpiNames) userName(id int64) string {
	if s := n.user[id]; s != "" {
		return s
	}
	return "gelöschter Nutzer"
}

func (n *dpiNames) device(user, peer int64) (name, sub string) {
	if p, ok := n.peer[peer]; ok {
		return p[0], n.userName(user) + " · " + p[1]
	}
	if peer == 0 {
		return "mehrere VLESS-Zugänge", n.userName(user)
	}
	return "gelöschtes Gerät", n.userName(user)
}

func (n *dpiNames) exitName(id int64) string {
	if s := n.exit[id]; s != "" {
		return s
	}
	return "gelöschter Ausgang"
}

func dpiProtoName(p string) string {
	switch p {
	case "tls":
		return "HTTPS (TLS)"
	case "quic":
		return "HTTPS (QUIC)"
	case "http":
		return "HTTP, unverschlüsselt"
	case "tcp":
		return "Sonstiges TCP"
	case "udp":
		return "Sonstiges UDP"
	}
	return dpi.AppInfo(p).Name
}

func catName(id string) string {
	for _, c := range dpi.Cats {
		if c[0] == id {
			return c[1]
		}
	}
	return id
}

// GET /api/dpi?from&to&grain&tz und Filter user, peer, app, cat, host, proto, cc, exit
func (a *API) dpiStats(w http.ResponseWriter, r *http.Request) {
	p := parsePeriod(r)
	q := r.URL.Query()
	f := store.DPIFilter{Since: p.since, Until: p.until, User: qInt(r, "user"), Peer: qInt(r, "peer"), Host: q.Get("host"), Proto: q.Get("proto"), CC: q.Get("cc")}
	if q.Has("app") {
		f.Apps = []string{q.Get("app")}
	} else if c := q.Get("cat"); c != "" {
		f.Apps = []string{}
		for id, ap := range dpi.Apps() {
			if ap.Cat == c {
				f.Apps = append(f.Apps, id)
			}
		}
	}
	if q.Has("exit") {
		x, err := strconv.ParseInt(q.Get("exit"), 10, 64)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "Ausgang ungültig")
			return
		}
		f.Exit = &x
	}
	names, err := a.dpiNames()
	if err != nil {
		fail(w, err)
		return
	}
	sums, err := a.St.DPISum(f)
	if err != nil {
		fail(w, err)
		return
	}
	hours, err := a.St.DPISeries(f)
	if err != nil {
		fail(w, err)
		return
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	users, devs, apps, cats, hosts, protos, ccs, exits := newDPIGroup(), newDPIGroup(), newDPIGroup(), newDPIGroup(), newDPIGroup(), newDPIGroup(), newDPIGroup(), newDPIGroup()
	hostApps := map[string]map[string]int64{}
	var total store.DPIVal
	for k, v := range sums {
		total.Add(v)
		ap := dpi.AppInfo(k.App)
		dev := id(k.User) + "/" + id(k.Peer)
		users.add(id(k.User), dev, v)
		devs.add(dev, k.App, v)
		apps.add(k.App, dev, v)
		cats.add(ap.Cat, k.App, v)
		protos.add(k.Proto, "", v)
		ccs.add(k.CC, "", v)
		exits.add(id(k.Exit), dev, v)
		if k.Host != "" {
			hosts.add(k.Host, dev, v)
			if hostApps[k.Host] == nil {
				hostApps[k.Host] = map[string]int64{}
			}
			hostApps[k.Host][k.App] += v.Up + v.Down + 1
		}
	}
	for k, x := range users.m {
		n, _ := strconv.ParseInt(k, 10, 64)
		x.Name = names.userName(n)
	}
	for k := range sums {
		x := devs.m[id(k.User)+"/"+id(k.Peer)]
		x.Name, x.Sub = names.device(k.User, k.Peer)
	}
	for k, x := range apps.m {
		ap := dpi.AppInfo(k)
		x.Name, x.Cat = ap.Name, ap.Cat
	}
	for k, x := range cats.m {
		x.Name = catName(k)
	}
	for k, x := range protos.m {
		x.Name = dpiProtoName(k)
	}
	for k, x := range exits.m {
		n, _ := strconv.ParseInt(k, 10, 64)
		x.Name = names.exitName(n)
	}
	for h, m := range hostApps {
		x, best := hosts.m[h], int64(-1)
		for ap, n := range m {
			if n > best || n == best && ap < x.App {
				best, x.App = n, ap
			}
		}
		x.Cat = dpi.AppInfo(x.App).Cat
		x.Sub = dpi.AppInfo(x.App).Name
		if h == "*" {
			x.Name = "weitere Ziele"
		}
	}

	// Verlauf je Kategorie
	type point struct {
		T   int64  `json:"t"`
		Cat string `json:"cat"`
		store.DPIVal
	}
	type pk struct {
		t   int64
		cat string
	}
	pts := map[pk]*point{}
	for _, h := range hours {
		k := pk{p.key(h.Hour), dpi.AppInfo(h.App).Cat}
		if pts[k] == nil {
			pts[k] = &point{T: k.t, Cat: k.cat}
		}
		pts[k].Add(h.DPIVal)
	}
	series := make([]*point, 0, len(pts))
	for _, x := range pts {
		series = append(series, x)
	}
	sort.Slice(series, func(i, j int) bool {
		if series[i].T != series[j].T {
			return series[i].T < series[j].T
		}
		return series[i].Cat < series[j].Cat
	})

	out := p.meta()
	put := func(name string, g *dpiGroup, limit int) []*dpiRow {
		rows, n := g.top(limit)
		out[name], out["n_"+name] = rows, n
		return rows
	}
	uRows, dRows := put("users", users, 200), put("devices", devs, 500)
	aRows := put("apps", apps, 300)
	put("cats", cats, 50)
	put("hosts", hosts, 500)
	put("protos", protos, 50)
	cRows, xRows := put("countries", ccs, 250), put("exits", exits, 100)
	// Flussbild: Wer → Anwendung → Weg → Land. Ist ein Nutzer gewählt, stehen links seine Geräte.
	who := uRows
	if f.User != 0 || f.Peer != 0 {
		who = dRows
	}
	out["flow"] = dpiSankey(sums, who, aRows, xRows, cRows, f.User != 0 || f.Peer != 0)
	out["series"], out["total"], out["cat_names"], out["state"] = series, total, dpi.Cats, a.E.DPIState()
	if f.Apps == nil && f.Host == "" && f.Proto == "" && f.CC == "" && f.Exit == nil {
		// gesamter Verkehr laut Zugängen, zum Vergleich; erst ab dem Beginn der Aufzeichnung
		if first := a.St.DPISince(); first != 0 {
			if n, err := a.St.PeerTrafficRange(max(p.since, first), p.until, f.User, f.Peer); err == nil {
				out["counted"] = n
			}
		}
	}
	writeJSON(w, out)
}

type sankeyNode struct {
	ID   string `json:"id"`
	Col  int    `json:"col"`
	Key  string `json:"key"` // "" + rest = zusammengefasst
	Name string `json:"name"`
	Sub  string `json:"sub,omitempty"`
	Cat  string `json:"cat,omitempty"`
	Rest bool   `json:"rest,omitempty"`
	V    int64  `json:"v"`
}

type sankeyLink struct {
	From string `json:"from"`
	To   string `json:"to"`
	V    int64  `json:"v"`
}

// dpiSankey fasst je Spalte alles jenseits der größten Einträge zu „Übrige“ zusammen.
func dpiSankey(sums map[store.DPIKey]store.DPIVal, who, apps, exits, ccs []*dpiRow, devices bool) map[string]any {
	limits := [4]int{8, 10, 6, 8}
	cols := [4][]*dpiRow{who, apps, exits, ccs}
	keep := [4]map[string]*dpiRow{}
	for c, rows := range cols {
		keep[c] = map[string]*dpiRow{}
		n := limits[c]
		if len(rows) == n+1 { // „Übrige“ für einen einzigen Eintrag wäre Unsinn
			n++
		}
		for _, x := range rows[:min(n, len(rows))] {
			keep[c][x.Key] = x
		}
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	nodes, links := map[string]*sankeyNode{}, map[[2]string]int64{}
	for k, v := range sums {
		n := v.Up + v.Down
		if n <= 0 {
			continue
		}
		left := id(k.User)
		if devices {
			left += "/" + id(k.Peer)
		}
		prev := ""
		for c, key := range [4]string{left, k.App, id(k.Exit), k.CC} {
			nid := strconv.Itoa(c) + ":" + key
			x := keep[c][key]
			if x == nil {
				nid = strconv.Itoa(c) + "~"
			}
			nd := nodes[nid]
			if nd == nil {
				nd = &sankeyNode{ID: nid, Col: c, Rest: true, Name: "Übrige"}
				if x != nil {
					nd.Key, nd.Name, nd.Sub, nd.Cat, nd.Rest = key, x.Name, x.Sub, x.Cat, false
				}
				nodes[nid] = nd
			}
			nd.V += n
			if prev != "" {
				links[[2]string{prev, nid}] += n
			}
			prev = nid
		}
	}
	ns := make([]*sankeyNode, 0, len(nodes))
	for _, n := range nodes {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool {
		a, b := ns[i], ns[j]
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Rest != b.Rest {
			return b.Rest
		}
		if a.V != b.V {
			return a.V > b.V
		}
		return a.ID < b.ID
	})
	ls := make([]sankeyLink, 0, len(links))
	for k, v := range links {
		ls = append(ls, sankeyLink{k[0], k[1], v})
	}
	slices.SortFunc(ls, func(a, b sankeyLink) int {
		if a.From != b.From {
			return strings.Compare(a.From, b.From)
		}
		return strings.Compare(a.To, b.To)
	})
	return map[string]any{"nodes": ns, "links": ls}
}

// GET /api/dpi/live?user&peer – laufende Verbindungen.
func (a *API) dpiLive(w http.ResponseWriter, r *http.Request) {
	names, err := a.dpiNames()
	if err != nil {
		fail(w, err)
		return
	}
	type row struct {
		engine.DPIFlow
		Device  string `json:"device"`
		Owner   string `json:"owner"`
		AppName string `json:"app_name"`
		Cat     string `json:"cat"`
		ProtoN  string `json:"proto_name"`
		ExitN   string `json:"exit_name"`
	}
	flows, total := a.E.DPILive(qInt(r, "user"), qInt(r, "peer"))
	rows := make([]row, 0, len(flows))
	for _, f := range flows {
		x := row{DPIFlow: f, ProtoN: dpiProtoName(f.Proto), ExitN: names.exitName(f.Exit)}
		x.Device, x.Owner = names.device(f.User, f.Peer)
		ap := dpi.AppInfo(f.App)
		x.AppName, x.Cat = ap.Name, ap.Cat
		rows = append(rows, x)
	}
	writeJSON(w, map[string]any{"flows": rows, "total": total, "state": a.E.DPIState()})
}

// POST /api/dpi/reset {user} – Aufzeichnung löschen (0 = alles).
func (a *API) dpiReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		User int64 `json:"user"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := a.E.ResetDPI(in.User); err != nil {
		fail(w, err)
		return
	}
	a.E.Log("info", "Verkehrsanalyse: Aufzeichnung gelöscht von "+adminOf(r).Username)
	writeJSON(w, map[string]bool{"ok": true})
}
