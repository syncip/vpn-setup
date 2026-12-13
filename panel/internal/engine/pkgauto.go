package engine

// Automatische Paket-Updates über Debians „unattended-upgrades“: Das Panel schreibt nur die Einstellung
// (was, wann) und liest das Ergebnis aus dem Protokoll. Eingespielt wird von apt-daily-upgrade.timer,
// also auch dann, wenn das Panel nicht läuft. Neu gestartet wird der Rechner nie von selbst.
// Xray, Hysteria2 und das Panel sind keine Debian-Pakete und bleiben unberührt.
// Im Docker-Image gibt es das nicht – dort kommen Pakete mit dem nächsten Image.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	pkgAutoBin      = "/usr/bin/unattended-upgrade"
	pkgAutoConf     = "/etc/apt/apt.conf.d/52vpnpanel"
	pkgAutoLog      = "/var/log/unattended-upgrades/unattended-upgrades.log"
	pkgAutoUnit     = "vpnpanel-packages"
	pkgAutoSeen     = "state:pkg_auto_seen" // zuletzt gemeldeter Lauf (Unix-Zeit)
	pkgListTimer    = "/etc/systemd/system/apt-daily.timer.d/vpnpanel.conf"
	pkgUpgradeTimer = "/etc/systemd/system/apt-daily-upgrade.timer.d/vpnpanel.conf"
)

// PkgAutoRun: ein Lauf von unattended-upgrades.
type PkgAutoRun struct {
	At       int64    `json:"at"`
	State    string   `json:"state"` // ok | none | error | running
	Packages []string `json:"packages,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// PkgAuto: Stand der automatischen Updates (für System → Updates).
type PkgAuto struct {
	Mode      string      `json:"mode"` // 0 | security | all
	Hour      int         `json:"hour"`
	Installed bool        `json:"installed"`
	Docker    bool        `json:"docker,omitempty"`
	Running   bool        `json:"running,omitempty"`
	Last      *PkgAutoRun `json:"last,omitempty"`
	// Stale: Dienste, die noch mit ersetzten Bibliotheken laufen – wirksam wird das Update erst nach deren Neustart
	Stale []string `json:"stale,omitempty"`
}

func (e *Engine) pkgAutoHour() int { return min(23, max(0, atoi(e.Setting("pkg_auto_hour"), 4))) }

// pkgAutoOn: automatische Updates sind eingestellt und können laufen.
func (e *Engine) pkgAutoOn() bool {
	return !InDocker() && e.Setting("pkg_auto") != "0" && (e.Sys.DryRun() || e.Sys.Exists(pkgAutoBin))
}

// pkgHow: wie Debian-Pakete eingespielt werden (für Hinweise und Meldungen).
func (e *Engine) pkgHow() string {
	if e.pkgAutoOn() {
		return fmt.Sprintf("Sicherheitsupdates werden täglich ab %d Uhr automatisch eingespielt.", e.pkgAutoHour())
	}
	if InDocker() {
		return "Sie kommen mit dem nächsten Docker-Image."
	}
	return "Einspielen mit „apt full-upgrade“ im Container."
}

// pkgAutoConfig: Einstellung für apt. Die Herkunft wird erst geleert, sonst käme die Vorgabe aus
// 50unattended-upgrades dazu. Geänderte Konfigurationsdateien (z. B. nginx.conf) bleiben, wie sie sind.
func pkgAutoConfig(mode string) string {
	on := "1"
	if mode == "0" {
		on = "0"
	}
	stable := ""
	if mode == "all" {
		stable = "\t\"origin=Debian,codename=${distro_codename},label=Debian\";\n"
	}
	return fmt.Sprintf(`// Vom VPN-Panel geschrieben (System → Updates) – Änderungen gehen beim nächsten Anwenden verloren.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "%s";
#clear Unattended-Upgrade::Origins-Pattern;
#clear Unattended-Upgrade::Allowed-Origins;
Unattended-Upgrade::Origins-Pattern {
	"origin=Debian,codename=${distro_codename},label=Debian-Security";
	"origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
%s};
Unattended-Upgrade::Automatic-Reboot "false";
Dpkg::Options { "--force-confdef"; "--force-confold"; };
`, on, stable)
}

func timerDropIn(hours string) string {
	return "# Vom VPN-Panel geschrieben (System → Updates)\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* " + hours + ":00\nRandomizedDelaySec=20m\n"
}

// applyPkgAuto schreibt die Einstellung für unattended-upgrades und die Uhrzeit der Timer.
func (e *Engine) applyPkgAuto() {
	if InDocker() {
		return
	}
	if !e.Sys.DryRun() && !e.Sys.Exists("/etc/apt/apt.conf.d") {
		return // kein Debian
	}
	h := e.pkgAutoHour()
	if _, err := e.Sys.WriteFile(pkgAutoConf, []byte(pkgAutoConfig(e.Setting("pkg_auto"))), 0o644); err != nil {
		e.setErr("pkgauto", "Automatische Updates: "+err.Error())
		return
	}
	changed := false
	for _, f := range []struct{ path, hours string }{
		{pkgListTimer, fmt.Sprintf("%02d,%02d", (h+23)%24, (h+11)%24)}, // Listen eine Stunde vorher und noch einmal 12 Stunden später
		{pkgUpgradeTimer, fmt.Sprintf("%02d", h)},
	} {
		ch, err := e.Sys.WriteFile(f.path, []byte(timerDropIn(f.hours)), 0o644)
		if err != nil {
			e.setErr("pkgauto", "Automatische Updates: "+err.Error())
			return
		}
		changed = changed || ch
	}
	if changed {
		_, _ = e.Sys.Run("systemctl", "daemon-reload")
		_, _ = e.Sys.Run("systemctl", "enable", "apt-daily.timer", "apt-daily-upgrade.timer")
		if _, err := e.Sys.Run("systemctl", "restart", "apt-daily.timer", "apt-daily-upgrade.timer"); err != nil {
			e.setErr("pkgauto", "Automatische Updates: "+firstLine(err.Error()))
			return
		}
	}
	e.setErr("pkgauto", "")
}

// RunPkgAutoNow spielt die Updates jetzt ein (und installiert unattended-upgrades, falls es fehlt).
// Läuft als eigene systemd-Einheit, damit ein Neustart des Panels es nicht unterbricht.
func (e *Engine) RunPkgAutoNow() error {
	if InDocker() {
		return errors.New("Im Docker-Container kommen Pakete mit dem nächsten Image: docker compose pull && docker compose up -d")
	}
	if e.pkgAutoRunning() {
		return errors.New("Updates werden gerade eingespielt")
	}
	e.applyPkgAuto()
	const script = `export DEBIAN_FRONTEND=noninteractive
apt-get -q -o DPkg::Lock::Timeout=300 update
[ -x ` + pkgAutoBin + ` ] || apt-get -q -y -o DPkg::Lock::Timeout=300 install --no-install-recommends unattended-upgrades || exit 1
exec ` + pkgAutoBin
	_, _ = e.Sys.Run("systemctl", "reset-failed", pkgAutoUnit)
	if _, err := e.Sys.Run("systemd-run", "--unit="+pkgAutoUnit, "--collect", "--quiet",
		"--description=VPN-Panel: Sicherheitsupdates", "/bin/sh", "-c", script); err != nil {
		return errors.New("Updates starten: " + firstLine(err.Error()))
	}
	return nil
}

func (e *Engine) pkgAutoRunning() bool {
	return !e.Sys.DryRun() && (e.unitActive(pkgAutoUnit) || e.unitActive("apt-daily-upgrade.service"))
}

var uuLineRe = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ ([A-Z]+) (.*)$`)

// parsePkgAutoLog liest den letzten Lauf aus dem Protokoll von unattended-upgrades (nil = keiner).
func parsePkgAutoLog(out string, loc *time.Location) *PkgAutoRun {
	var r *PkgAutoRun
	for _, line := range strings.Split(out, "\n") {
		m := uuLineRe.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		msg := m[3]
		if strings.HasPrefix(msg, "Starting unattended upgrades script") {
			r = &PkgAutoRun{State: "running"}
			if t, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], loc); err == nil {
				r.At = t.Unix()
			}
			continue
		}
		if r == nil {
			continue
		}
		switch {
		case m[2] == "ERROR" || m[2] == "CRITICAL":
			r.State = "error"
			if r.Error == "" {
				r.Error = firstLine(msg)
			}
		case strings.HasPrefix(msg, "Packages that will be upgraded:"):
			r.Packages = strings.Fields(strings.TrimPrefix(msg, "Packages that will be upgraded:"))
		case r.State == "error":
		case strings.HasPrefix(msg, "All upgrades installed"):
			r.State = "ok"
		case strings.HasPrefix(msg, "No packages found that can be upgraded"):
			r.State = "none"
		}
	}
	return r
}

// pkgAutoLast: letzter Lauf (Ende des Protokolls reicht).
func (e *Engine) pkgAutoLast() *PkgAutoRun {
	if e.Sys.DryRun() {
		return &PkgAutoRun{At: time.Now().Add(-9 * time.Hour).Unix(), State: "ok", Packages: []string{"libexpat1", "nginx", "nginx-common"}}
	}
	b, err := e.Sys.ReadFile(pkgAutoLog)
	if err != nil {
		return nil
	}
	if n := 128 << 10; len(b) > n {
		b = b[len(b)-n:]
	}
	r := parsePkgAutoLog(string(b), time.Local)
	if r != nil && r.State == "running" && !e.pkgAutoRunning() {
		if len(r.Packages) == 0 {
			r.State = "none"
		} else {
			r.State, r.Error = "error", "abgebrochen, bevor alle Pakete eingespielt waren"
		}
	}
	return r
}

// PkgAutoState: Stand für die Oberfläche.
func (e *Engine) PkgAutoState() PkgAuto {
	p := PkgAuto{Mode: e.Setting("pkg_auto"), Hour: e.pkgAutoHour(), Docker: InDocker()}
	if p.Docker {
		return p
	}
	p.Installed = e.Sys.DryRun() || e.Sys.Exists(pkgAutoBin)
	p.Running = e.pkgAutoRunning()
	p.Last = e.pkgAutoLast()
	if e.Sys.DryRun() {
		p.Stale = []string{"vpn-openvpn@ovpn3"}
	} else {
		p.Stale = staleUnits("/proc")
	}
	return p
}

// watchPkgAuto meldet einen neuen Lauf einmal im Ereignisprotokoll; true = es wurde etwas eingespielt
// bzw. versucht (dann die Liste der Updates neu prüfen).
func (e *Engine) watchPkgAuto() bool {
	if e.Sys.DryRun() || InDocker() {
		return false
	}
	r := e.pkgAutoLast()
	if r == nil || r.State == "running" || r.At == 0 {
		return false
	}
	seen, _ := strconv.ParseInt(e.St.GetSetting(pkgAutoSeen, ""), 10, 64)
	if r.At <= seen {
		return false
	}
	_ = e.St.SetSetting(pkgAutoSeen, strconv.FormatInt(r.At, 10))
	if time.Since(time.Unix(r.At, 0)) > 48*time.Hour {
		return false // alter Lauf von vor der Einrichtung
	}
	switch r.State {
	case "ok":
		e.Log("info", fmt.Sprintf("Paket-Updates automatisch eingespielt (%d): %s", len(r.Packages), clip(strings.Join(r.Packages, ", "), 400)))
	case "error":
		e.Log("error", "Automatische Paket-Updates fehlgeschlagen: "+r.Error)
	default:
		return false
	}
	return true
}

// staleUnits: Dienste, deren Prozesse noch gelöschte (= durch ein Update ersetzte) Bibliotheken benutzen.
func staleUnits(proc string) []string {
	var out []string
	files, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "maps"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil || !mapsStale(string(b)) {
			continue
		}
		cg, err := os.ReadFile(filepath.Join(filepath.Dir(f), "cgroup"))
		if err != nil {
			continue
		}
		if u := cgroupUnit(string(cg)); u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	slices.Sort(out)
	return out
}

func mapsStale(maps string) bool {
	for _, line := range strings.Split(maps, "\n") {
		if !strings.HasSuffix(line, " (deleted)") {
			continue
		}
		i := strings.IndexByte(line, '/')
		if i < 0 {
			continue
		}
		if p := line[i:]; (strings.HasPrefix(p, "/usr/lib") || strings.HasPrefix(p, "/lib")) && strings.Contains(p, ".so") {
			return true
		}
	}
	return false
}

// cgroupUnit: systemd-Dienst aus /proc/<pid>/cgroup ("" = keiner).
func cgroupUnit(cg string) string {
	for _, line := range strings.Split(cg, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "/")
		for i := len(parts) - 1; i >= 0; i-- {
			if u, ok := strings.CutSuffix(parts[i], ".service"); ok {
				return u
			}
		}
	}
	return ""
}
