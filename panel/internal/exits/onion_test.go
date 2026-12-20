package exits

import (
	"net/netip"
	"strings"
	"testing"

	"vpnpanel/internal/system"
)

// TestOnion: .onion-Namen löst die Gruppe über ihren Tor-Ausgang auf; dessen Schein-Adressen sind
// fest an ihn gebunden (Set ov<Gruppe>_<Ausgang>), auch wenn ein anderer Ausgang aktiv ist.
func TestOnion(t *testing.T) {
	f := newRotFixture(t, "", false)
	if _, _, ok := f.m.OnionDNS(7); ok {
		t.Fatal("Gruppe ohne Tor-Ausgang darf .onion nicht auflösen")
	}
	f.byID[2].Type = "tor"
	id, addr, ok := f.m.OnionDNS(7)
	if !ok || id != 2 || addr != "127.0.0.1:19202" {
		t.Fatalf("OnionDNS: %d %q %v", id, addr, ok)
	}
	if !IsOnionAddr(netip.MustParseAddr("198.19.255.1")) || IsOnionAddr(netip.MustParseAddr("198.20.0.1")) {
		t.Fatal("IsOnionAddr")
	}

	// Set für den Tor-Ausgang steht in der Tabelle, auch ohne Ausnahmen der Block-Prüfung
	dry := f.env.Sys.(*system.Dry)
	f.env.Set("exits:pins", "")
	f.m.syncPins(f.env)
	in := strings.Join(dry.Stdin, "\n")
	if !strings.Contains(in, "set ov1_2 {") || !strings.Contains(in, "ip daddr @ov1_2 ct mark set ct mark & 0x80ffffff | 0x42000000") {
		t.Fatalf("Set fehlt:\n%s", in)
	}

	// nur Schein-Adressen werden gelernt
	dry.Stdin = nil
	f.m.LearnOnion(f.env, 7, 2, []netip.Addr{netip.MustParseAddr("198.18.0.5"), netip.MustParseAddr("192.0.2.1")})
	in = strings.Join(dry.Stdin, "\n")
	if !strings.Contains(in, "add element inet vpnexits ov1_2 { 198.18.0.5 timeout 3600s }") || strings.Contains(in, "192.0.2.1") {
		t.Fatalf("gelernt:\n%s", in)
	}

	// Ausnahmen der Block-Prüfung ändern sich → die .onion-Adressen bleiben
	f.m.SetOverrides(f.env, map[int64]map[string]int64{})
	f.m.mu.Lock()
	el := f.m.ovElementsLocked(ovKey{7, 2})
	f.m.mu.Unlock()
	if len(el) != 1 || !strings.HasPrefix(el[0], "198.18.0.5 timeout ") {
		t.Fatalf("vergessen: %v", el)
	}

	// Tor-Ausgang ausgeschaltet → kein Tor mehr in der Gruppe
	f.byID[2].Enabled = false
	if _, _, ok := f.m.OnionDNS(7); ok {
		t.Fatal("ausgeschalteter Tor-Ausgang")
	}
}
