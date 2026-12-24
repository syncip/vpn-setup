// Package api: JSON-API für die Oberfläche, Abo-Auslieferung und statische Dateien.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"vpnpanel/internal/engine"
	"vpnpanel/internal/store"
)

type API struct {
	E       *engine.Engine
	St      *store.Store
	Static  fs.FS
	Secure  bool // Cookies nur über HTTPS
	Version string
	limiter *limiter
	codes   usedCodes
	// Restart: Dienst neu starten (setzt main; nil = nicht möglich), z. B. nach dem Einspielen einer Sicherung
	Restart func()
}

func New(e *engine.Engine, static fs.FS, secure bool, version string) *API {
	liveOnline = e.PeerLiveOnline
	liveSince = e.PeerLiveSince
	return &API{E: e, St: e.St, Static: static, Secure: secure, Version: version, limiter: newLimiter()}
}

type ctxKey int

const adminKey ctxKey = 1

func (a *API) Handler() http.Handler {
	api := http.NewServeMux()
	// Anmeldung
	api.HandleFunc("POST /api/auth/login", a.login)
	api.HandleFunc("POST /api/auth/logout", a.logout)
	api.HandleFunc("GET /api/auth/me", a.auth(a.me))
	api.HandleFunc("POST /api/auth/password", a.auth(a.changePassword))
	api.HandleFunc("POST /api/auth/totp/setup", a.auth(a.totpSetup))
	api.HandleFunc("POST /api/auth/totp/enable", a.auth(a.totpEnable))
	api.HandleFunc("POST /api/auth/totp/disable", a.auth(a.totpDisable))
	api.HandleFunc("GET /api/auth/sessions", a.auth(a.sessions))
	api.HandleFunc("DELETE /api/auth/sessions", a.auth(a.logoutOthers))
	api.HandleFunc("PUT /api/auth/profile", a.auth(a.updateProfile))
	api.HandleFunc("GET /api/auth/logins", a.auth(a.loginLog))
	api.HandleFunc("GET /api/notify", a.auth(a.notifyState))
	api.HandleFunc("PUT /api/notify/password", a.auth(a.notifyPassword))
	api.HandleFunc("DELETE /api/notify/password", a.auth(a.notifyPassword))
	api.HandleFunc("POST /api/notify/test", a.auth(a.notifyTest))
	api.HandleFunc("GET /api/backup", a.auth(a.backupState))
	api.HandleFunc("POST /api/backup/export", a.auth(a.backupExport))
	api.HandleFunc("POST /api/backup/restore", a.auth(a.backupRestore))
	api.HandleFunc("DELETE /api/backup/restore", a.auth(a.backupCancel))
	api.HandleFunc("GET /api/backup/points", a.auth(a.listPoints))
	api.HandleFunc("POST /api/backup/points", a.auth(a.createPoint))
	api.HandleFunc("DELETE /api/backup/points/{id}", a.auth(a.deletePoint))
	api.HandleFunc("POST /api/backup/points/{id}/download", a.auth(a.downloadPoint))
	api.HandleFunc("POST /api/backup/points/{id}/restore", a.auth(a.restorePoint))
	api.HandleFunc("GET /api/backup/remote", a.auth(a.remoteInfo))
	api.HandleFunc("PUT /api/backup/remote", a.auth(a.remoteSave))
	api.HandleFunc("DELETE /api/backup/remote", a.auth(a.remoteRemove))
	api.HandleFunc("POST /api/backup/remote/test", a.auth(a.remoteTest))
	api.HandleFunc("POST /api/backup/remote/host", a.auth(a.remoteHost))
	api.HandleFunc("POST /api/backup/remote/run", a.auth(a.remoteRun))
	api.HandleFunc("GET /api/backup/remote/files", a.auth(a.remoteFiles))
	api.HandleFunc("POST /api/backup/remote/files/{name}/download", a.auth(a.remoteDownload))
	api.HandleFunc("GET /api/admins", a.auth(a.listAdmins))
	api.HandleFunc("POST /api/admins", a.auth(a.createAdmin))
	api.HandleFunc("DELETE /api/admins/{id}", a.auth(a.deleteAdmin))

	api.HandleFunc("GET /api/meta", a.auth(a.meta))
	api.HandleFunc("POST /api/update/check", a.auth(a.checkUpdate))
	api.HandleFunc("GET /api/update/status", a.auth(a.updateStatus))
	api.HandleFunc("POST /api/update/install", a.auth(a.updateInstall))
	api.HandleFunc("POST /api/update/rollback", a.auth(a.updateRollback))
	api.HandleFunc("GET /api/overview", a.auth(a.overview))

	api.HandleFunc("GET /api/users", a.auth(a.listUsers))
	api.HandleFunc("POST /api/users", a.auth(a.createUser))
	api.HandleFunc("GET /api/users/{id}", a.auth(a.getUser))
	api.HandleFunc("PUT /api/users/{id}", a.auth(a.updateUser))
	api.HandleFunc("DELETE /api/users/{id}", a.auth(a.deleteUser))
	api.HandleFunc("POST /api/users/{id}/reset", a.auth(a.resetUser))
	api.HandleFunc("POST /api/users/{id}/token", a.auth(a.newToken))
	api.HandleFunc("GET /api/users/{id}/traffic", a.auth(a.userTraffic))

	api.HandleFunc("POST /api/peers", a.auth(a.createPeer))
	api.HandleFunc("GET /api/peers/{id}", a.auth(a.getPeer))
	api.HandleFunc("PUT /api/peers/{id}", a.auth(a.updatePeer))
	api.HandleFunc("DELETE /api/peers/{id}", a.auth(a.deletePeer))
	api.HandleFunc("GET /api/peers/{id}/config", a.auth(a.peerConfig))
	api.HandleFunc("GET /api/peers/{id}/traffic", a.auth(a.peerTraffic))

	api.HandleFunc("GET /api/servers", a.auth(a.listServers))
	api.HandleFunc("POST /api/servers", a.auth(a.createServer))
	api.HandleFunc("GET /api/servers/{id}", a.auth(a.getServer))
	api.HandleFunc("PUT /api/servers/{id}", a.auth(a.updateServer))
	api.HandleFunc("DELETE /api/servers/{id}", a.auth(a.deleteServer))
	api.HandleFunc("GET /api/servers/{id}/network", a.auth(a.network))
	api.HandleFunc("GET /api/servers/{id}/traffic", a.auth(a.serverTraffic))
	api.HandleFunc("GET /api/servers/totals", a.auth(a.serverTotals))

	api.HandleFunc("GET /api/plans", a.auth(a.listPlans))
	api.HandleFunc("POST /api/plans", a.auth(a.createPlan))
	api.HandleFunc("PUT /api/plans/{id}", a.auth(a.updatePlan))
	api.HandleFunc("DELETE /api/plans/{id}", a.auth(a.deletePlan))

	api.HandleFunc("GET /api/exits", a.auth(a.listExits))
	api.HandleFunc("POST /api/exits", a.auth(a.createExit))
	api.HandleFunc("PUT /api/exits/{id}", a.auth(a.updateExit))
	api.HandleFunc("DELETE /api/exits/{id}", a.auth(a.deleteExit))
	api.HandleFunc("POST /api/exits/check", a.auth(a.checkExits))
	api.HandleFunc("GET /api/exits/traffic", a.auth(a.exitTraffic))
	api.HandleFunc("GET /api/exits/totals", a.auth(a.exitTotals))
	api.HandleFunc("GET /api/exits/live", a.auth(a.exitLive))
	api.HandleFunc("POST /api/exits/{id}/check", a.auth(a.checkExit))
	api.HandleFunc("POST /api/exits/{id}/newnym", a.auth(a.exitNewIdentity))
	api.HandleFunc("POST /api/exits/{id}/reset-usage", a.auth(a.resetExitUsage))
	api.HandleFunc("POST /api/groups/{id}/reset-usage", a.auth(a.resetGroupUsage))
	api.HandleFunc("GET /api/alarms", a.auth(a.listAlarms))
	api.HandleFunc("POST /api/alarms", a.auth(a.createAlarm))
	api.HandleFunc("PUT /api/alarms/{id}", a.auth(a.updateAlarm))
	api.HandleFunc("DELETE /api/alarms/{id}", a.auth(a.deleteAlarm))
	api.HandleFunc("POST /api/alarms/{id}/test", a.auth(a.testAlarm))
	api.HandleFunc("POST /api/groups", a.auth(a.createGroup))
	api.HandleFunc("PUT /api/groups/{id}", a.auth(a.updateGroup))
	api.HandleFunc("DELETE /api/groups/{id}", a.auth(a.deleteGroup))
	api.HandleFunc("POST /api/groups/{id}/switch", a.auth(a.switchGroup))
	api.HandleFunc("POST /api/groups/{id}/rotate", a.auth(a.rotateGroup))
	api.HandleFunc("GET /api/groups/{id}/block", a.auth(a.groupBlock))
	api.HandleFunc("POST /api/groups/{id}/block/check", a.auth(a.checkGroupBlock))
	api.HandleFunc("DELETE /api/groups/{id}/block", a.auth(a.resetGroupBlock))
	api.HandleFunc("GET /api/iplists", a.auth(a.listIPLists))
	api.HandleFunc("POST /api/iplists", a.auth(a.createIPList))
	api.HandleFunc("PUT /api/iplists/{id}", a.auth(a.updateIPList))
	api.HandleFunc("DELETE /api/iplists/{id}", a.auth(a.deleteIPList))
	api.HandleFunc("POST /api/iplists/{id}/refresh", a.auth(a.refreshIPList))
	api.HandleFunc("GET /api/netaccess", a.auth(a.listNetAccess))
	api.HandleFunc("POST /api/netaccess", a.auth(a.createNetAccess))
	api.HandleFunc("PUT /api/netaccess/{id}", a.auth(a.updateNetAccess))
	api.HandleFunc("DELETE /api/netaccess/{id}", a.auth(a.deleteNetAccess))
	api.HandleFunc("GET /api/routes", a.auth(a.listRoutes))
	api.HandleFunc("POST /api/routes", a.auth(a.createRoute))
	api.HandleFunc("PUT /api/routes/{id}", a.auth(a.updateRoute))
	api.HandleFunc("DELETE /api/routes/{id}", a.auth(a.deleteRoute))
	api.HandleFunc("POST /api/routes/assign", a.auth(a.assignRoute))
	api.HandleFunc("GET /api/topology", a.auth(a.topology))
	api.HandleFunc("GET /api/effective", a.auth(a.effective))
	api.HandleFunc("POST /api/peers/{id}/reach", a.auth(a.setReach))

	api.HandleFunc("GET /api/dns", a.auth(a.dnsOverview))
	api.HandleFunc("PUT /api/dns/settings", a.auth(a.dnsSettings))
	api.HandleFunc("POST /api/dns/profiles", a.auth(a.createDNSProfile))
	api.HandleFunc("PUT /api/dns/profiles/{id}", a.auth(a.updateDNSProfile))
	api.HandleFunc("DELETE /api/dns/profiles/{id}", a.auth(a.deleteDNSProfile))
	api.HandleFunc("GET /api/dns/smart/stats", a.auth(a.smartStats))
	api.HandleFunc("POST /api/dns/smart/stats/reset", a.auth(a.resetSmartStats))
	api.HandleFunc("POST /api/dns/smart", a.auth(a.createSmartDNS))
	api.HandleFunc("PUT /api/dns/smart/{id}", a.auth(a.updateSmartDNS))
	api.HandleFunc("DELETE /api/dns/smart/{id}", a.auth(a.deleteSmartDNS))
	api.HandleFunc("POST /api/dns/lists", a.auth(a.createDNSList))
	api.HandleFunc("PUT /api/dns/lists/{id}", a.auth(a.updateDNSList))
	api.HandleFunc("DELETE /api/dns/lists/{id}", a.auth(a.deleteDNSList))
	api.HandleFunc("POST /api/dns/lists/{id}/refresh", a.auth(a.refreshDNSList))
	api.HandleFunc("GET /api/dns/lists/{id}/entries", a.auth(a.dnsListEntries))
	api.HandleFunc("POST /api/dns/lists/{id}/entries", a.auth(a.editDNSListEntries))
	api.HandleFunc("GET /api/dns/lists/search", a.auth(a.searchDNSLists))
	api.HandleFunc("GET /api/dns/presets/{i}/entries", a.auth(a.previewDNSPreset))
	api.HandleFunc("GET /api/dns/log", a.auth(a.dnsLog))
	api.HandleFunc("GET /api/dns/stats", a.auth(a.dnsStats))
	api.HandleFunc("POST /api/dns/pause", a.auth(a.dnsPause))
	api.HandleFunc("POST /api/dns/check", a.auth(a.dnsCheck))
	api.HandleFunc("POST /api/dns/speedtest", a.auth(a.dnsSpeedTest))
	api.HandleFunc("GET /api/dns/clients", a.auth(a.dnsExternal))
	api.HandleFunc("GET /api/dns/seen", a.auth(a.dnsSeenDetail))
	api.HandleFunc("POST /api/dns/auto", a.auth(a.dnsAutoNow))
	api.HandleFunc("GET /api/dns/live", a.auth(a.dnsLive))
	api.HandleFunc("GET /api/dns/tls", a.auth(a.dnsTLSState))
	api.HandleFunc("POST /api/dns/tls/renew", a.auth(a.dnsTLSRenew))
	api.HandleFunc("PUT /api/dns/tls/token", a.auth(a.dnsCFToken))
	api.HandleFunc("DELETE /api/dns/tls/token", a.auth(a.dnsCFToken))
	api.HandleFunc("POST /api/dns/tls/token/verify", a.auth(a.dnsCFTokenVerify))
	api.HandleFunc("POST /api/dns/clients", a.auth(a.createDNSClient))
	api.HandleFunc("PUT /api/dns/clients/{id}", a.auth(a.updateDNSClient))
	api.HandleFunc("DELETE /api/dns/clients/{id}", a.auth(a.deleteDNSClient))
	api.HandleFunc("DELETE /api/dns/seen", a.auth(a.forgetDNSSeen))

	api.HandleFunc("GET /api/settings", a.auth(a.getSettings))
	api.HandleFunc("PUT /api/settings", a.auth(a.putSettings))
	api.HandleFunc("GET /api/system", a.auth(a.system))
	api.HandleFunc("POST /api/system/apply", a.auth(a.applyNow))
	api.HandleFunc("POST /api/system/collect", a.auth(a.collectNow))
	api.HandleFunc("GET /api/system/portcheck", a.auth(a.portCheckLast))
	api.HandleFunc("POST /api/system/portcheck", a.auth(a.portCheck))
	api.HandleFunc("GET /api/events", a.auth(a.events))
	api.HandleFunc("GET /api/traffic", a.auth(a.traffic))
	api.HandleFunc("GET /api/traffic/totals", a.auth(a.trafficTotals))
	api.HandleFunc("GET /api/live", a.auth(a.live))
	api.HandleFunc("GET /api/dpi", a.auth(a.dpiStats))
	api.HandleFunc("GET /api/dpi/live", a.auth(a.dpiLive))
	api.HandleFunc("POST /api/dpi/reset", a.auth(a.dpiReset))
	api.HandleFunc("GET /api/status", a.auth(a.status))
	api.HandleFunc("GET /api/layout", a.auth(a.getLayout))
	api.HandleFunc("GET /api/security/locks", a.auth(a.listLocks))
	api.HandleFunc("GET /api/search", a.auth(a.searchIndex))
	api.HandleFunc("GET /api/updates", a.auth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.E.PkgUpdates(a.Version)) }))
	api.HandleFunc("POST /api/updates/check", a.auth(func(w http.ResponseWriter, r *http.Request) {
		if a.E.Setting("update_check") != "0" && !a.E.Sys.DryRun() {
			a.E.CheckUpdate(a.Version)
		}
		writeJSON(w, a.E.CheckPkgUpdates(a.Version))
	}))
	api.HandleFunc("POST /api/updates/packages", a.auth(a.runPkgAuto))
	api.HandleFunc("POST /api/updates/refresh", a.auth(func(w http.ResponseWriter, r *http.Request) { writeJSON(w, a.E.RefreshPkgLists(a.Version)) }))
	api.HandleFunc("POST /api/security/locks", a.auth(a.addLock))
	api.HandleFunc("POST /api/security/locks/remove", a.auth(a.removeLock))
	api.HandleFunc("PUT /api/layout", a.auth(a.putLayout))

	static := a.staticHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.secHeaders(w)
		host := hostOnly(r.Host)
		// Abo: https://sub.domain/<token> oder https://panel.domain/sub/<token>
		// Auf der Abo-Domain gibt es nur die Abo-Links – keine Oberfläche, keine API.
		if sub := a.E.Setting("sub_host"); sub != "" && strings.EqualFold(host, sub) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.NotFound(w, r)
				return
			}
			a.subscription(w, r, strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/sub/"), "/"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/sub/") {
			a.subscription(w, r, strings.TrimPrefix(r.URL.Path, "/sub/"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "vpnpanel" {
				errJSON(w, http.StatusForbidden, "ungültige Anfrage")
				return
			}
			limit := int64(1 << 20)
			if r.URL.Path == "/api/backup/restore" && r.Method == http.MethodPost {
				limit = maxRestoreUpload + 1<<20 // Upload einer Sicherung (nur angemeldet, siehe auth)
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			api.ServeHTTP(w, r)
			return
		}
		static.ServeHTTP(w, r)
	})
}

func (a *API) secHeaders(w http.ResponseWriter) {
	h := w.Header()
	if a.Secure {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

func (a *API) staticHandler() http.Handler {
	files := http.FileServer(http.FS(a.Static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if f, err := a.Static.Open(p); err == nil {
				f.Close()
				if strings.HasPrefix(p, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		// Single-Page-App: alles andere liefert index.html
		data, err := fs.ReadFile(a.Static, "index.html")
		if err != nil {
			http.Error(w, "Oberfläche nicht gebaut", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	})
}

// ---------- Hilfen ----------

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		errJSON(w, http.StatusNotFound, "nicht gefunden")
		return
	}
	errJSON(w, http.StatusBadRequest, err.Error())
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		return errors.New("ungültige Eingabe: " + err.Error())
	}
	return nil
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func (a *API) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// CF-Connecting-IP nur glauben, wenn die Verbindung wirklich von Cloudflare kommt –
	// sonst könnte jeder die Login-Sperre mit einem erfundenen Header umgehen.
	if a.E.Setting("trust_cloudflare") == "1" {
		if ip := r.Header.Get("CF-Connecting-IP"); ip != "" && fromCloudflare(host) {
			if p, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
				return p.String()
			}
		}
	}
	return host
}

// Cloudflare-Netze (https://www.cloudflare.com/ips/)
var cfNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
		108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13
		104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
		2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func fromCloudflare(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, n := range cfNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func nowUnix() int64 { return time.Now().Unix() }

// HookHandler: interner Endpunkt (nur 127.0.0.1) für Dienste wie Hysteria2.
// POST /hook/<server-id>/<geheimnis>
func (a *API) HookHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hook/{id}/{secret}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		resp, err := a.E.Hook(id, r.PathValue("secret"), body)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, resp)
	})
	return mux
}
