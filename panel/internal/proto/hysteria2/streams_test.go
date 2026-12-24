package hysteria2

import (
	"encoding/json"
	"testing"

	"vpnpanel/internal/proto"
	"vpnpanel/internal/store"
)

// Antwort von GET /dump/streams (Beispiel aus der Hysteria-Doku, Kennung angepasst).
func TestStreamDump(t *testing.T) {
	const js = `{"streams":[
{"state":"estab","auth":"p5","connection":3191736581,"stream":4,"req_addr":"192.0.2.1:80","hooked_req_addr":"example.com:80","tx":3937,"rx":4441,"initial_at":"2024-11-08T16:07:45.956956773+09:00","last_active_at":"2024-11-08T16:07:47.121503203+09:00"},
{"state":"estab","auth":"p5","connection":1,"stream":8,"req_addr":"[2001:db8::1]:443","hooked_req_addr":"","tx":1,"rx":2},
{"state":"estab","auth":"fremd","connection":1,"stream":9,"req_addr":"192.0.2.1:80","tx":1,"rx":2},
{"state":"init","auth":"p5","connection":1,"stream":10,"req_addr":"","tx":0,"rx":0}]}`
	var d streamDump
	if err := json.Unmarshal([]byte(js), &d); err != nil {
		t.Fatal(err)
	}
	sb := &proto.ServerBundle{Server: &store.Server{ID: 2}, Peers: []*proto.PeerBundle{{Peer: &store.Peer{ID: 5}}}}
	s := d.streams(sb)
	if len(s) != 2 {
		t.Fatalf("erwartet 2, bekommen %+v", s)
	}
	if a := s[0]; a.Peer != 5 || a.Host != "example.com" || a.Port != 80 || a.Up != 3937 || a.Down != 4441 {
		t.Errorf("Name aus dem Sniffing: %+v", a)
	}
	if b := s[1]; b.Host != "2001:db8::1" || b.Port != 443 || b.ID == s[0].ID {
		t.Errorf("IPv6 ohne Namen: %+v", b)
	}
}
