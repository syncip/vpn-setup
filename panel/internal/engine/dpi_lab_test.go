//go:build lab

package engine

// Labortest Verkehrsanalyse: Gerät (Namensraum) → dieser Rechner → Ziel (Namensraum), mit echtem
// Mitschnitt, conntrack-Zählern und der Markierung von Xray.
//
//	GOOS=linux go test -c -tags lab -o enginelab ./internal/engine && sudo ./enginelab -test.v -test.run LabDPI

import (
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnpanel/internal/dpi"
	"vpnpanel/internal/proto"
	"vpnpanel/internal/store"
	"vpnpanel/internal/system"
)

func TestLabDPI(t *testing.T) {
	sh := func(must bool, line string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", line).CombinedOutput()
		if err != nil && must {
			t.Fatalf("%s: %v\n%s", line, err, out)
		}
		return string(out)
	}
	clean := func() {
		sh(false, "ip netns del dpic; ip netns del dpis; ip link del dpc0; ip link del dps0; nft delete table inet "+dpiTable+"; nft delete table ip dpilab")
	}
	clean()
	t.Cleanup(clean)
	fwd := strings.TrimSpace(sh(true, "sysctl -n net.ipv4.ip_forward"))
	acct := strings.TrimSpace(sh(false, "sysctl -n "+dpiAcct))
	t.Cleanup(func() {
		sh(false, "sysctl -qw net.ipv4.ip_forward="+fwd)
		if acct == "0" {
			sh(false, "sysctl -qw "+dpiAcct+"=0")
		}
	})
	sh(true, `set -e
ip netns add dpic; ip netns add dpis
ip link add dpc0 type veth peer name c0 netns dpic
ip link add dps0 type veth peer name s0 netns dpis
ip addr add 10.99.1.1/24 dev dpc0; ip addr add 10.99.2.1/24 dev dps0
ip link set dpc0 up; ip link set dps0 up
ip -n dpic addr add 10.99.1.2/24 dev c0; ip -n dpic link set c0 up; ip -n dpic route add default via 10.99.1.1
ip -n dpis addr add 10.99.2.2/24 dev s0; ip -n dpis link set s0 up; ip -n dpis link set lo up
sysctl -qw net.ipv4.ip_forward=1
nft add table ip dpilab
nft 'add chain ip dpilab post { type nat hook postrouting priority 100; }'
nft add rule ip dpilab post oifname dps0 masquerade`)
	for _, p := range []string{"443", "80"} {
		srv := exec.Command("ip", "netns", "exec", "dpis", "python3", "-m", "http.server", p, "-d", "/etc")
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	}
	e, who := dpiEngine(t)
	e.Sys = system.Real{}
	who.one = map[netip.Addr]int64{netip.MustParseAddr("10.99.1.2"): 1}
	e.setupDPI()
	if len(e.dpi.errs) > 0 {
		t.Fatalf("Einrichten: %v", e.dpi.errs)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- dpi.Capture(stop, e.dpi.hit) }()
	time.Sleep(1500 * time.Millisecond)
	poll := func() {
		out, err := e.Sys.Run("conntrack", "-L", "-f", "ipv4")
		if err != nil {
			t.Fatal(err)
		}
		e.applyDPI(time.Now(), who, dpi.ParseConntrack(out), nil, nil, true)
	}
	poll()
	sh(false, "ip netns exec dpic curl -sk -m 4 --resolve www.netflix.com:443:10.99.2.2 https://www.netflix.com/")
	sh(true, "ip netns exec dpic curl -s -m 4 -o /dev/null -H 'Host: shop.example.org' http://10.99.2.2/services")
	// wie Xray: eigene Verbindung mit Nutzer-Markierung (Nutzer 30, ein VLESS-Zugang)
	sh(true, `python3 - <<'PY'
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,36,`+strconv.Itoa(proto.MarkBase+30)+`); s.settimeout(4)
s.connect(("10.99.2.2",80)); s.sendall(b"GET /hostname HTTP/1.0\r\nHost: github.com\r\n\r\n"); s.recv(4096); s.close()
PY`)
	poll()
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("Mitschnitt: %v", err)
	}
	got := map[string]store.DPIVal{}
	for k, v := range e.dpi.agg {
		got[strconv.Itoa(int(k.User))+" "+k.App+" "+k.Host+" "+k.Proto] = *v
	}
	t.Logf("%+v", got)
	for _, k := range []string{"10 netflix netflix.com tls", "10 web shop.example.org http", "30 github github.com http"} {
		if v := got[k]; v.Up == 0 || v.Down == 0 || v.Conns != 1 {
			t.Errorf("%s: %+v", k, v)
		}
	}
	if v := got["10 web shop.example.org http"]; v.Down < 5000 { // /etc/services
		t.Errorf("Menge zu klein: %+v", v)
	}
	if e.dpi.errs["count"] != "" {
		t.Error(e.dpi.errs["count"])
	}
}
