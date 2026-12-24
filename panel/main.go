// vpnpanel – Webinterface und Verwaltung für WireGuard + VLESS/Reality (und weitere Protokolle).
//
//	vpnpanel serve            Dienst (Weboberfläche, Abo, Statistik)
//	vpnpanel <befehl>         Kommandozeile, auch als „vpn <befehl>“ (Symlink)
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // Zeitzonen für Tages-/Wochen-/Monatsstatistik, auch ohne Paket tzdata

	proxyproto "github.com/pires/go-proxyproto"

	"vpnpanel/internal/api"
	"vpnpanel/internal/backup"
	"vpnpanel/internal/engine"
	_ "vpnpanel/internal/proto/hysteria2"
	_ "vpnpanel/internal/proto/openvpn"
	_ "vpnpanel/internal/proto/proxy"
	"vpnpanel/internal/proto/shaping"
	_ "vpnpanel/internal/proto/vless"
	_ "vpnpanel/internal/proto/wireguard"
	"vpnpanel/internal/store"
	"vpnpanel/internal/system"
	"vpnpanel/internal/tor2socks"
	"vpnpanel/internal/webui"
)

// version: bei jedem Release anheben (build.sh kann sie mit VERSION=… überschreiben)
var version = "0.34.0"

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type opts struct {
	db, dataDir, listen, direct, hook, cert, key, legacy string
	proxy, dev, demo                                     bool
	demoUsers                                            int
}

func parseOpts(args []string) (*opts, []string) {
	fs := flag.NewFlagSet("vpnpanel", flag.ExitOnError)
	o := &opts{}
	fs.StringVar(&o.dataDir, "data", env("VPNPANEL_DATA", "/etc/vpn"), "Datenverzeichnis")
	fs.StringVar(&o.db, "db", env("VPNPANEL_DB", ""), "Datenbank (Standard: <data>/panel.db)")
	fs.StringVar(&o.listen, "listen", env("VPNPANEL_LISTEN", "127.0.0.1:8480"), "Adresse des Webservers")
	fs.StringVar(&o.direct, "direct", env("VPNPANEL_DIRECT", ""), "zusätzlicher direkter Zugang ohne nginx, z. B. 0.0.0.0:9443 (leer = aus)")
	fs.StringVar(&o.hook, "hook", env("VPNPANEL_HOOK", "127.0.0.1:8479"), "interner HTTP-Endpunkt für Dienste (Hysteria2-Anmeldung), nur lokal")
	fs.StringVar(&o.cert, "tls-cert", env("VPNPANEL_CERT", ""), "TLS-Zertifikat (z. B. Cloudflare-Origin)")
	fs.StringVar(&o.key, "tls-key", env("VPNPANEL_KEY", ""), "TLS-Schlüssel")
	fs.BoolVar(&o.proxy, "proxy-protocol", env("VPNPANEL_PROXY", "1") == "1", "PROXY-Protocol von nginx erwarten")
	fs.BoolVar(&o.dev, "dev", false, "Testmodus: keine Systembefehle, Dateien unter <data>/dryroot")
	fs.BoolVar(&o.demo, "demo", false, "Demo-Daten anlegen (nur mit -dev)")
	fs.IntVar(&o.demoUsers, "demo-users", 0, "zusätzliche Demo-Nutzer mit Geräten anlegen, um viele Nutzer zu testen (nur mit -dev -demo)")
	fs.StringVar(&o.legacy, "legacy", env("VPNPANEL_LEGACY", "/etc/vpn"), "Verzeichnis des bisherigen Setups (Übernahme)")
	_ = fs.Parse(args)
	if o.db == "" {
		o.db = filepath.Join(o.dataDir, "panel.db")
	}
	return o, fs.Args()
}

func open(o *opts) (*engine.Engine, error) {
	if err := os.MkdirAll(o.dataDir, 0o700); err != nil {
		return nil, err
	}
	pointBeforeUpgrade(o) // vor den Migrationen – auch wenn zuerst ein CLI-Befehl die neue Version startet
	st, err := store.Open(o.db)
	if err != nil {
		return nil, err
	}
	var sys system.Runner = system.Real{}
	lock := "/run/vpnpanel.lock"
	if o.dev {
		sys = &system.Dry{Root: filepath.Join(o.dataDir, "dryroot")}
		lock = ""
	}
	e := engine.New(st, sys, engine.Config{PanelBackend: o.listen, DataDir: o.dataDir, LockPath: lock, HookAddr: o.hook})
	e.PinOldDefaults()
	e.MigrateSmartDNS()
	e.MigrateExactDomains()
	e.MigrateRetention()
	return e, nil
}

func main() {
	log.SetFlags(log.LstdFlags)
	args := os.Args[1:]
	// Als „vpn“ aufgerufen → Kommandozeile
	if filepath.Base(os.Args[0]) == "vpn" {
		cli(args)
		return
	}
	if len(args) > 0 && args[0] == "version" {
		fmt.Println(version)
		return
	}
	// Wächter für das Update aus dem Panel (internal/engine/selfupdate.go), läuft per systemd-run
	if len(args) > 1 && args[0] == "update-apply" {
		if err := engine.UpdateApply(args[1]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(args) > 0 && args[0] == "serve" {
		serve(args[1:])
		return
	}
	// Tor-Ausgang: Schnittstelle exN → Tor (Dienst vpn-t2s@exN, siehe internal/exits/tor.go)
	if len(args) > 0 && args[0] == "tun2socks" {
		if err := tor2socks.Main(args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	cli(args)
}

func serve(args []string) {
	o, _ := parseOpts(args)
	// Abgelegte Wiederherstellung einspielen, bevor die Datenbank geöffnet wird
	if bak, err := backup.ApplyPending(o.dataDir); err != nil {
		log.Fatalf("Sicherung einspielen: %v (abgelegte Dateien in %s)", err, filepath.Join(o.dataDir, backup.PendingDir))
	} else if bak != "" {
		log.Printf("Sicherung eingespielt, bisherige Dateien liegen in %s", bak)
		restoredFrom = bak
	}
	e, err := open(o)
	if err != nil {
		log.Fatal(err)
	}
	defer e.St.Close()
	if restoredFrom != "" {
		e.Log("warn", "Sicherung eingespielt – bisherige Dateien liegen in "+restoredFrom)
	}

	if !o.dev {
		if ok, err := e.ImportLegacy(o.legacy); err != nil {
			log.Fatalf("Übernahme des bisherigen Setups: %v", err)
		} else if ok {
			log.Printf("Bisheriges Setup übernommen")
		}
	}
	if o.demo && o.dev {
		if err := seedDemo(e); err != nil {
			log.Printf("Demo-Daten: %v", err)
		}
		if err := seedDemoExits(e); err != nil {
			log.Printf("Demo-Ausgänge: %v", err)
		}
		if err := seedDemoMany(e, o.demoUsers); err != nil {
			log.Printf("Demo-Nutzer: %v", err)
		}
		if err := seedDemoDNS(e); err != nil {
			log.Printf("Demo-DNS: %v", err)
		}
		if err := seedDemoExitTraffic(e); err != nil {
			log.Printf("Demo-Verkehr der Ausgänge: %v", err)
		}
		e.DemoExtSeen()
		e.DemoSmartStats()
		e.SeedDemoDPI()
	}
	ensureAdmin(e, o)

	// Nach einem Neustart sind die tc-Regeln weg → beim ersten Anwenden komplett neu aufbauen
	shaping.Reset(e.Env().SetState)
	if err := e.Apply(); err != nil {
		log.Printf("Anwenden beim Start: %v", err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { e.Run(stop); close(done) }()
	go e.RunLive(stop)
	go e.RunUpdateCheck(stop, version)
	go e.RunExits(stop)
	go e.RunBlockCheck(stop)
	go e.RunLists(stop)
	dpiDone := make(chan struct{})
	go func() { e.RunDPI(stop); close(dpiDone) }()
	go e.RunUnbound(stop)
	go e.RunNotify(stop, version)
	go e.RunBackups(stop, version)
	if o.demo && o.dev {
		go e.RunDemoDNSLive(stop)
	}

	secure := o.cert != "" || !o.dev
	a := api.New(e, webui.FS(), secure, version)
	restart := make(chan struct{}, 1)
	a.Restart = func() {
		select {
		case restart <- struct{}{}:
		default:
		}
	}
	srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}

	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		log.Fatal(err)
	}
	if o.proxy && !o.dev {
		ln = &proxyproto.Listener{Listener: ln, ReadHeaderTimeout: 5 * time.Second}
	}
	go func() {
		var err error
		if o.cert != "" {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			log.Printf("Panel auf https://%s", o.listen)
			err = srv.ServeTLS(ln, o.cert, o.key)
		} else {
			log.Printf("Panel auf http://%s", o.listen)
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	// Interner Endpunkt für Dienste (Hysteria2 fragt hier bei jeder Anmeldung nach)
	var hsrv *http.Server
	if o.hook != "" {
		hln, err := net.Listen("tcp", o.hook)
		if err != nil {
			log.Fatalf("Interner Endpunkt %s: %v", o.hook, err)
		}
		hsrv = &http.Server{Handler: a.HookHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
		go func() {
			if err := hsrv.Serve(hln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}()
	}

	// Direkter Zugang (IP:Port) ohne nginx und ohne PROXY-Protocol. Hier kommt nichts über
	// Cloudflare, also darf CF-Connecting-IP nicht geglaubt werden (sonst umgehbare Login-Sperre).
	var dsrv *http.Server
	if o.direct != "" {
		h := a.Handler()
		dsrv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Del("CF-Connecting-IP")
			h.ServeHTTP(w, r)
		}), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
		dln, err := net.Listen("tcp", o.direct)
		if err != nil {
			log.Fatalf("Direkter Zugang %s: %v", o.direct, err)
		}
		go func() {
			var err error
			if o.cert != "" {
				dsrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
				log.Printf("Direkter Zugang auf https://%s", o.direct)
				err = dsrv.ServeTLS(dln, o.cert, o.key)
			} else {
				log.Printf("Direkter Zugang auf http://%s (ohne TLS!)", o.direct)
				err = dsrv.Serve(dln)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}()
	}

	// läuft: einem wartenden Update-Wächter „ok“ melden
	e.ConfirmUpdate(version)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	restarting := false
	select {
	case <-sig:
		log.Printf("Beende …")
	case <-restart:
		// Exit-Code ≠ 0: systemd (Restart=on-failure) startet den Dienst neu und spielt die Sicherung ein
		log.Printf("Neustart zum Einspielen der Sicherung …")
		restarting = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	if dsrv != nil {
		_ = dsrv.Shutdown(ctx)
	}
	if hsrv != nil {
		_ = hsrv.Shutdown(ctx)
	}
	close(stop)
	<-done
	<-dpiDone
	if restarting {
		_ = e.St.Close()
		os.Exit(3)
	}
}

// pointBeforeUpgrade: Startet eine andere Version als beim letzten Mal (neues Docker-Image,
// vpn-setup.sh, Update aus dem Panel), wird der Stand vor den Datenbank-Migrationen als
// Wiederherstellungspunkt gesichert.
func pointBeforeUpgrade(o *opts) {
	vf := filepath.Join(o.dataDir, backup.VersionFile)
	prev := ""
	if b, err := os.ReadFile(vf); err == nil {
		prev = strings.TrimSpace(string(b))
	}
	if prev == version {
		return
	}
	if o.dev {
		return
	}
	if _, err := os.Stat(o.db); err == nil && version != "dev" {
		from := prev
		if from == "" {
			from = "unbekannt"
		}
		schema, err := store.SnapshotFile(o.db, "") // Stand vorab, das Manifest entsteht vor der Kopie
		if err != nil {
			log.Printf("Wiederherstellungspunkt vor dem Start von %s: %v", version, err)
			return
		}
		p, err := backup.CreatePoint(o.dataDir, func(dst string) error { _, err := store.SnapshotFile(o.db, dst); return err },
			backup.Manifest{Version: from, Schema: schema}, backup.KindUpdate, "vor Start von "+version+" (vorher "+from+")")
		if err != nil {
			log.Printf("Wiederherstellungspunkt vor dem Start von %s: %v", version, err)
			return // Version nicht vermerken → beim nächsten Start erneut versuchen
		}
		log.Printf("Wiederherstellungspunkt %s angelegt (Stand von %s vor dem Start von %s)", p.ID, from, version)
	}
	_ = os.WriteFile(vf, []byte(version+"\n"), 0o600)
}

// restoredFrom: Ordner mit den Dateien vor dem Einspielen einer Sicherung (nur für die Meldung).
var restoredFrom string

// ensureAdmin legt beim ersten Start einen Administrator mit Zufallspasswort an.
func ensureAdmin(e *engine.Engine, o *opts) {
	admins, err := e.St.Admins()
	if err != nil || len(admins) > 0 {
		return
	}
	pw := api.RandomPassword()
	h, _ := api.HashPassword(pw)
	if err := e.St.SaveAdmin(&store.Admin{Username: "admin", PassHash: h}); err != nil {
		log.Printf("Administrator anlegen: %v", err)
		return
	}
	f := filepath.Join(o.dataDir, "panel-admin.txt")
	_ = os.WriteFile(f, []byte("Benutzer: admin\nPasswort: "+pw+"\n"), 0o600)
	log.Printf("Erster Administrator „admin“ angelegt, Passwort steht in %s (nach dem Anmelden ändern und 2FA einrichten)", f)
	e.Log("info", "Erster Administrator „admin“ angelegt")
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "Fehler: "+format+"\n", a...)
	os.Exit(1)
}

func trimArgs(args []string) []string {
	var out []string
	for _, a := range args {
		if strings.TrimSpace(a) != "" {
			out = append(out, a)
		}
	}
	return out
}
