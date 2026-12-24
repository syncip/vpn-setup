package proxy

// Verbindungen mit Ziel und Menge für die Verkehrsanalyse (internal/engine/dpi.go).

import (
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"

	"vpnpanel/internal/proto"
)

type flow struct {
	id            string
	peer          int64
	addr          string // Ziel „Name:Port“
	local, remote netip.AddrPort
	up, down      atomic.Int64
	closed        atomic.Bool
}

var flows = struct {
	sync.Mutex
	on  bool
	seq int64
	m   map[*flow]struct{}
}{m: map[*flow]struct{}{}}

// flowsMax: Schutz, falls niemand abholt.
const flowsMax = 50000

// openFlow meldet eine Verbindung an; nil, solange die Verkehrsanalyse aus ist.
func openFlow(peer int64, addr string, up net.Conn) *flow {
	flows.Lock()
	defer flows.Unlock()
	if !flows.on || len(flows.m) >= flowsMax {
		return nil
	}
	flows.seq++
	f := &flow{id: "px" + strconv.FormatInt(flows.seq, 10), peer: peer, addr: addr}
	if up != nil {
		if a, ok := up.LocalAddr().(*net.TCPAddr); ok {
			f.local = netip.AddrPortFrom(a.AddrPort().Addr().Unmap(), a.AddrPort().Port())
		}
		if a, ok := up.RemoteAddr().(*net.TCPAddr); ok {
			f.remote = netip.AddrPortFrom(a.AddrPort().Addr().Unmap(), a.AddrPort().Port())
		}
	}
	flows.m[f] = struct{}{}
	return f
}

func (f *flow) add(up, down int64) {
	if f != nil {
		f.up.Add(up)
		f.down.Add(down)
	}
}

// close: beim nächsten Abholen noch einmal melden, dann vergessen.
func (f *flow) close() {
	if f != nil {
		f.closed.Store(true)
	}
}

// TrackFlows schaltet das Merken der Ziele ein oder aus.
func TrackFlows(on bool) {
	flows.Lock()
	defer flows.Unlock()
	flows.on = on
	if !on {
		clear(flows.m)
	}
}

// Streams: Verbindungen seit dem letzten Abholen (laufende und inzwischen beendete).
func (Driver) Streams(env *proto.Env, servers []*proto.ServerBundle) ([]proto.Stream, error) {
	flows.Lock()
	defer flows.Unlock()
	out := make([]proto.Stream, 0, len(flows.m))
	for f := range flows.m {
		done := f.closed.Load() // vor den Zählern lesen, sonst fehlt der letzte Rest
		host, port, err := net.SplitHostPort(f.addr)
		if err == nil {
			p, _ := strconv.ParseUint(port, 10, 16)
			out = append(out, proto.Stream{ID: f.id, Peer: f.peer, Host: host, Port: uint16(p), Local: f.local, Remote: f.remote,
				Up: f.up.Load(), Down: f.down.Load()})
		}
		if done {
			delete(flows.m, f)
		}
	}
	return out, nil
}
