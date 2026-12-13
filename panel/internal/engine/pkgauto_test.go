package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParsePkgAutoLog(t *testing.T) {
	ok := `2026-12-12 04:03:11,120 INFO Starting unattended upgrades script
2026-12-12 04:03:11,121 INFO Allowed origins are: origin=Debian,codename=trixie,label=Debian-Security
2026-12-12 04:03:14,500 INFO Packages that will be upgraded: libssl3t64 openssl
2026-12-12 04:03:14,501 INFO Writing dpkg log to /var/log/unattended-upgrades/unattended-upgrades-dpkg.log
2026-12-12 04:03:31,002 INFO All upgrades installed
`
	r := parsePkgAutoLog(ok, time.UTC)
	if r == nil || r.State != "ok" || !slices.Equal(r.Packages, []string{"libssl3t64", "openssl"}) || r.At != time.Date(2026, 12, 12, 4, 3, 11, 0, time.UTC).Unix() {
		t.Fatalf("Erfolg: %+v", r)
	}
	none := ok + `2026-12-13 04:07:01,120 INFO Starting unattended upgrades script
2026-12-13 04:07:02,121 INFO No packages found that can be upgraded unattended and no pending auto-removals
`
	if r = parsePkgAutoLog(none, time.UTC); r.State != "none" || len(r.Packages) != 0 {
		t.Errorf("nichts zu tun: %+v", r)
	}
	bad := none + `2026-12-14 04:07:01,120 INFO Starting unattended upgrades script
2026-12-14 04:07:02,121 INFO Packages that will be upgraded: nginx
2026-12-14 04:07:09,121 ERROR Installing the upgrades failed!
2026-12-14 04:07:09,122 ERROR error message: installArchives() failed
`
	if r = parsePkgAutoLog(bad, time.UTC); r.State != "error" || r.Error != "Installing the upgrades failed!" {
		t.Errorf("Fehler: %+v", r)
	}
	if r = parsePkgAutoLog("", time.UTC); r != nil {
		t.Errorf("leeres Protokoll: %+v", r)
	}
}

func TestPkgAutoConfig(t *testing.T) {
	if c := pkgAutoConfig("security"); strings.Contains(c, `label=Debian"`) || !strings.Contains(c, `label=Debian-Security"`) || !strings.Contains(c, `Unattended-Upgrade "1"`) {
		t.Errorf("nur Sicherheit:\n%s", c)
	}
	if c := pkgAutoConfig("all"); !strings.Contains(c, `label=Debian"`) {
		t.Errorf("alle:\n%s", c)
	}
	if c := pkgAutoConfig("0"); !strings.Contains(c, `Unattended-Upgrade "0"`) {
		t.Errorf("aus:\n%s", c)
	}
}

func TestStaleUnits(t *testing.T) {
	dir := t.TempDir()
	write := func(pid, maps, cg string) {
		_ = os.MkdirAll(filepath.Join(dir, pid), 0o755)
		_ = os.WriteFile(filepath.Join(dir, pid, "maps"), []byte(maps), 0o644)
		_ = os.WriteFile(filepath.Join(dir, pid, "cgroup"), []byte(cg), 0o644)
	}
	write("10", "7f00-7f01 r-xp 00000000 08:01 123 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n", "0::/system.slice/system-vpn\\x2dopenvpn.slice/vpn-openvpn@ovpn3.service\n")
	write("11", "7f00-7f01 r-xp 00000000 08:01 124 /usr/lib/x86_64-linux-gnu/libssl.so.3\n7f02-7f03 rw-s 00000000 00:01 9 /dev/zero (deleted)\n", "0::/system.slice/nginx.service\n")
	if got := staleUnits(dir); !slices.Equal(got, []string{"vpn-openvpn@ovpn3"}) {
		t.Errorf("Dienste: %v", got)
	}
}
