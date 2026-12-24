package proxy

import (
	"testing"

	"vpnpanel/internal/proto"
)

// Verbindungen werden nur bei eingeschalteter Analyse gemerkt und nach dem Ende genau noch einmal gemeldet.
func TestFlows(t *testing.T) {
	get := func() []proto.Stream {
		s, err := Driver{}.Streams(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	TrackFlows(false)
	f := openFlow(1, "example.org:443", nil)
	f.add(1, 2) // nil-sicher
	f.close()
	if f != nil || len(get()) != 0 {
		t.Fatal("ausgeschaltet darf nichts gemerkt werden")
	}
	TrackFlows(true)
	defer TrackFlows(false)
	f = openFlow(7, "[2001:db8::1]:853", nil)
	f.add(10, 20)
	if s := get(); len(s) != 1 || s[0].Peer != 7 || s[0].Host != "2001:db8::1" || s[0].Port != 853 || s[0].Up != 10 || s[0].Down != 20 {
		t.Fatalf("laufend: %+v", s)
	}
	f.add(5, 0)
	f.close()
	if s := get(); len(s) != 1 || s[0].Up != 15 {
		t.Fatalf("letzter Stand fehlt: %+v", s)
	}
	if s := get(); len(s) != 0 {
		t.Fatalf("beendete Verbindung doppelt gemeldet: %+v", s)
	}
}
