package engine

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func q(n int) []byte { return append(make([]byte, 12), fmt.Sprintf("frage%d", n)...) }

func failN(g *dnsGate, key string, n int, now time.Time) {
	for i := 0; i < n; i++ {
		g.noteServer(key, q(i), false, 3000, now)
	}
}

// TestDNSPause: nach mehreren Ausfällen in Folge kommt ein Server zuletzt dran, nach der Pause wird
// er nebenbei gemessen und kehrt bei Erfolg zurück.
func TestDNSPause(t *testing.T) {
	g := &dnsGate{strategy: "order"}
	now := time.Unix(1_700_000_000, 0)
	list := []string{"76.76.2.0:53", "1.1.1.1:53"}
	failN(g, list[0], dnsFailRow-1, now)
	if o, _, _, _ := g.plan(list, 0, now); o[0] != list[0] {
		t.Fatalf("zu früh pausiert: %v", o)
	}
	g.noteServer(list[0], q(99), false, 3000, now)
	o, probe, _, down := g.plan(list, 0, now)
	if o[0] != list[1] || o[1] != list[0] || len(probe) != 0 || down {
		t.Fatalf("nicht pausiert: %v, Messung %v, down %v", o, probe, down)
	}
	later := now.Add(dnsPauseMin + time.Second)
	o, probe, _, _ = g.plan(list, 0, later)
	if o[0] != list[1] || !slices.Equal(probe, []string{list[0]}) {
		t.Fatalf("nach der Pause: %v, Messung %v", o, probe)
	}
	if _, probe, _, _ = g.plan(list, 0, later); len(probe) != 0 {
		t.Fatalf("doppelt gemessen: %v", probe)
	}
	g.noteServer(list[0], q(1), false, 3000, later) // weiter kaputt → längere Pause
	if d := g.srv[list[0]].until.Sub(later); d != 2*dnsPauseMin {
		t.Errorf("zweite Pause %v", d)
	}
	g.noteServer(list[0], q(1), true, 10, later)
	if o, _, _, _ = g.plan(list, 0, later); o[0] != list[0] {
		t.Errorf("nach Erfolg nicht zurück: %v", o)
	}
}

// TestDNSPauseFlaky: ein Server, der oft, aber nie dreimal in Folge ausfällt, pausiert auch;
// wiederholte Versuche derselben Frage zählen nur einmal; wenige Ausfälle schaden nicht.
func TestDNSPauseFlaky(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	g := &dnsGate{}
	for i := 0; i < 60; i++ {
		g.noteServer("a", q(i), i%2 == 0, 20, now)
		g.noteServer("b", q(i), i%10 != 0, 20, now)
		g.noteServer("c", q(7), false, 3000, now)
	}
	if g.srv["a"].until.IsZero() && g.srv["a"].pause == 0 {
		t.Error("jeder zweite Versuch fällt aus, aber keine Pause")
	}
	if !g.srv["b"].until.IsZero() {
		t.Error("10 % Ausfälle dürfen nicht pausieren")
	}
	if !g.srv["c"].until.IsZero() {
		t.Error("dieselbe Frage darf nur einmal zählen")
	}
}

// TestDNSPaths: Ausfälle über eine Ausgangsgruppe zählen nicht für den direkten Weg.
func TestDNSPaths(t *testing.T) {
	g := &dnsGate{strategy: "fastest"}
	now := time.Unix(1_700_000_000, 0)
	list := []string{"1.1.1.1:53", "9.9.9.9:53"}
	for _, srv := range list {
		g.noteServer(srvKey(srv, 0), q(0), true, 10, now)
		failN(g, srvKey(srv, 0x70), 5, now)
	}
	if _, _, _, down := g.plan(list, 0, now); down {
		t.Error("direkter Weg gilt als gestört")
	}
	if _, _, _, down := g.plan(list, 0x70, now); !down {
		t.Error("Weg über die Gruppe gilt nicht als gestört")
	}
	if b, _ := g.exchange(q(1), list, 0x70, false); b != nil {
		t.Error("Antwort trotz Pause")
	}
	if k := srvKey("127.0.0.1:5401", 0x70); k != "127.0.0.1:5401" {
		t.Errorf("Unbound der Gruppe: %q", k)
	}
	if s, m := splitKey(srvKey("[2606:4700::1111]:53", 0x70)); s != "[2606:4700::1111]:53" || m != 0x70 {
		t.Errorf("splitKey: %q %d", s, m)
	}
}

// TestDNSStrategies: schnellster zuerst, träge Server setzen beim Reihum aus, beide werden nebenbei gemessen.
func TestDNSStrategies(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	list := []string{"a:53", "b:53", "c:53"}
	for _, strategy := range []string{"fastest", "roundrobin"} {
		g := &dnsGate{strategy: strategy}
		for i := 0; i < 30; i++ {
			g.noteServer("a:53", q(i), true, 1400, now)
			g.noteServer("b:53", q(i), true, 8, now)
			g.noteServer("c:53", q(i), true, 30, now)
		}
		first, probes := map[string]int{}, map[string]int{}
		for i := 0; i < 400; i++ {
			o, p, _, _ := g.plan(list, 0, now)
			if len(o) != 3 {
				t.Fatalf("%s: Server verloren: %v", strategy, o)
			}
			first[o[0]]++
			for _, x := range p {
				probes[x]++
			}
		}
		if first["a:53"] != 0 || probes["a:53"] == 0 {
			t.Errorf("%s: träger Server zuerst gefragt (%v) oder nie gemessen (%v)", strategy, first, probes)
		}
		if strategy == "roundrobin" && (first["b:53"] < 150 || first["c:53"] < 150) {
			t.Errorf("reihum ungleich verteilt: %v", first)
		}
		if strategy == "fastest" && first["b:53"] != 400 {
			t.Errorf("nicht immer der schnellste: %v", first)
		}
	}
}
