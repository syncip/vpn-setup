package engine

// Externe Sicherung: einmal am Tag eine verschlüsselte Sicherung auf einem anderen Rechner ablegen
// (WebDAV oder SFTP, siehe internal/backup/remote). Das Ziel steht bewusst nicht in den normalen
// Einstellungen, sondern unter „state:backup_remote“ und ist nur mit Passwort/2FA änderbar: Wer es
// setzt, bekommt alle Schlüssel des Panels. Zugangsdaten liegen in secrets.env.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"vpnpanel/internal/backup"
	"vpnpanel/internal/backup/remote"
	"vpnpanel/internal/store"
)

const (
	remoteKey      = "state:backup_remote"
	remoteStateKey = "state:backup_remote_state"

	secRemotePw  = "BACKUP_REMOTE_PASSWORD_B64"
	secRemoteKey = "BACKUP_REMOTE_SSHKEY_B64"
	secRemoteEnc = "BACKUP_REMOTE_ENCRYPT_B64"

	remoteEvery   = 23*time.Hour + 30*time.Minute
	remoteTimeout = 15 * time.Minute
	remoteStale   = 49 * time.Hour // so lange ohne neue Sicherung → „Braucht Aufmerksamkeit“
)

// RemoteBackup: das Ziel (ohne Geheimnisse).
type RemoteBackup struct {
	Enabled bool   `json:"enabled"`
	Type    string `json:"type"` // webdav | sftp
	URL     string `json:"url"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Dir     string `json:"dir"`
	Auth    string `json:"auth"` // password | key (nur SFTP)
	Keep    int    `json:"keep"`
	HostKey string `json:"host_key"` // bestätigter Schlüssel des SFTP-Servers
}

// RemoteBackupState: letzter Lauf.
type RemoteBackupState struct {
	Since int64  `json:"since"` // eingerichtet seit
	Try   int64  `json:"try"`
	OK    int64  `json:"ok"`
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Error string `json:"error"`
	Fails int    `json:"fails"`
}

type remoteState struct {
	run     sync.Mutex // nur eine Übertragung gleichzeitig
	mu      sync.Mutex
	running bool
	seen    *remote.UnknownHostKey // zuletzt gesehener, noch nicht bestätigter Server
}

func (e *Engine) RemoteBackup() RemoteBackup {
	c := RemoteBackup{Type: remote.TypeWebDAV, Port: 22, Dir: "vpn-backup", Auth: "password", Keep: 14}
	_ = json.Unmarshal([]byte(e.St.GetSetting(remoteKey, "")), &c)
	return c
}

func (e *Engine) remoteStatus() RemoteBackupState {
	var s RemoteBackupState
	_ = json.Unmarshal([]byte(e.St.GetSetting(remoteStateKey, "")), &s)
	return s
}

func (e *Engine) saveRemoteStatus(s RemoteBackupState) {
	b, _ := json.Marshal(s)
	_ = e.St.SetSetting(remoteStateKey, string(b))
}

// Geheimnisse als Base64: secrets.env kennt nur einzelne Zeilen und schneidet Anführungszeichen ab.
func (e *Engine) secretB64(key string) string {
	b, err := base64.StdEncoding.DecodeString(e.secret(key))
	if err != nil {
		return ""
	}
	return string(b)
}

func (e *Engine) setSecretB64(key, val, comment string) error {
	if val != "" {
		val = base64.StdEncoding.EncodeToString([]byte(val))
	}
	return e.setSecret(key, val, comment)
}

// ---------- Einrichten ----------

func (c *RemoteBackup) check() error {
	c.URL, c.Host, c.User, c.Dir = strings.TrimSpace(c.URL), strings.ToLower(strings.TrimSpace(c.Host)), strings.TrimSpace(c.User), strings.TrimSpace(c.Dir)
	for _, v := range []string{c.URL, c.Host, c.User, c.Dir} {
		if len(v) > 500 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return errors.New("Eingabe zu lang oder mit Steuerzeichen")
		}
	}
	for _, seg := range strings.Split(strings.ReplaceAll(c.Dir, "\\", "/"), "/") {
		if seg == ".." {
			return errors.New("Ordner: ohne „..“")
		}
	}
	if c.Keep < 1 || c.Keep > 365 {
		return errors.New("Aufbewahrung: 1 bis 365 Sicherungen")
	}
	switch c.Type {
	case remote.TypeWebDAV:
		c.Auth, c.HostKey = "password", ""
		if _, err := remote.CheckURL(c.URL); err != nil {
			return err
		}
	case remote.TypeSFTP:
		if _, err := netip.ParseAddr(c.Host); err != nil && (c.Host == "" || !hostSettingRe.MatchString(c.Host)) {
			return errors.New("Server: Hostname oder IP-Adresse")
		}
		if c.Port < 1 || c.Port > 65535 {
			return errors.New("Port: 1 bis 65535")
		}
		if c.User == "" {
			return errors.New("Benutzername fehlt")
		}
		if c.Auth != "password" && c.Auth != "key" {
			return errors.New("Anmeldung: Passwort oder SSH-Schlüssel")
		}
	default:
		return errors.New("Art des Ziels: WebDAV oder SFTP")
	}
	return nil
}

// SetRemoteBackup speichert das Ziel. Leere Geheimnisse lassen die bisherigen stehen.
func (e *Engine) SetRemoteBackup(c RemoteBackup, password, encrypt string) error {
	if err := c.check(); err != nil {
		return err
	}
	if encrypt != "" && len([]rune(encrypt)) < backup.MinPassword {
		return fmt.Errorf("Passwort der Sicherung: mindestens %d Zeichen", backup.MinPassword)
	}
	if encrypt == "" && e.secret(secRemoteEnc) == "" {
		return errors.New("Passwort der Sicherung fehlt – ohne es ließe sich die Datei nie wieder öffnen")
	}
	old := e.RemoteBackup()
	c.HostKey = ""
	if old.Type == c.Type && old.Host == c.Host && old.Port == c.Port {
		c.HostKey = old.HostKey
	}
	if c.Auth == "password" && password == "" && e.secret(secRemotePw) == "" && (c.User != "" || c.Type == remote.TypeSFTP) {
		return errors.New("Passwort für das Ziel fehlt")
	}
	if password != "" {
		if err := e.setSecretB64(secRemotePw, password, "Externe Sicherung: Zugang zum Ziel"); err != nil {
			return err
		}
	}
	if encrypt != "" {
		if err := e.setSecretB64(secRemoteEnc, encrypt, "Externe Sicherung: Passwort der Dateien"); err != nil {
			return err
		}
	}
	if c.Auth == "key" && e.secret(secRemoteKey) == "" {
		k, err := remote.NewKey("vpnpanel")
		if err != nil {
			return err
		}
		if err := e.setSecretB64(secRemoteKey, k, "Externe Sicherung: SSH-Schlüssel"); err != nil {
			return err
		}
	}
	b, _ := json.Marshal(c)
	if err := e.St.SetSetting(remoteKey, string(b)); err != nil {
		return err
	}
	s := e.remoteStatus()
	if s.Since == 0 || !old.Enabled {
		s.Since = time.Now().Unix()
	}
	s.Error, s.Fails = "", 0
	e.saveRemoteStatus(s)
	return nil
}

// RemoveRemoteBackup vergisst Ziel und Zugangsdaten. Dateien am Ziel bleiben.
func (e *Engine) RemoveRemoteBackup() error {
	for _, k := range []string{secRemotePw, secRemoteKey, secRemoteEnc} {
		if err := e.setSecret(k, "", ""); err != nil {
			return err
		}
	}
	e.saveRemoteStatus(RemoteBackupState{})
	return e.St.SetSetting(remoteKey, "")
}

// ConfirmRemoteHost übernimmt den zuletzt gesehenen Server, wenn der Fingerabdruck stimmt.
func (e *Engine) ConfirmRemoteHost(fingerprint string) error {
	e.rem.mu.Lock()
	seen := e.rem.seen
	e.rem.mu.Unlock()
	if seen == nil || seen.Fingerprint != fingerprint {
		return errors.New("Der Server hat sich inzwischen anders gemeldet – bitte noch einmal prüfen")
	}
	c := e.RemoteBackup()
	c.HostKey = seen.Key
	b, _ := json.Marshal(c)
	return e.St.SetSetting(remoteKey, string(b))
}

// RemoteBackupInfo: Stand für die Oberfläche (ohne Geheimnisse).
func (e *Engine) RemoteBackupInfo() map[string]any {
	c := e.RemoteBackup()
	out := map[string]any{"config": c, "state": e.remoteStatus(), "configured": e.St.GetSetting(remoteKey, "") != "",
		"password_set": e.secret(secRemotePw) != "", "encrypt_set": e.secret(secRemoteEnc) != "", "min_password": backup.MinPassword}
	if k := e.secretB64(secRemoteKey); k != "" {
		if p, err := remote.PublicKey(k, "vpnpanel"); err == nil {
			out["public_key"] = p
		}
	}
	if c.HostKey != "" {
		if f, err := remote.Fingerprint(c.HostKey); err == nil {
			out["fingerprint"] = f
		}
	}
	e.rem.mu.Lock()
	out["running"] = e.rem.running
	e.rem.mu.Unlock()
	return out
}

// ---------- Übertragen ----------

func (e *Engine) openRemote(ctx context.Context) (remote.Target, error) {
	c := e.RemoteBackup()
	if e.St.GetSetting(remoteKey, "") == "" {
		return nil, errors.New("Kein externes Ziel eingerichtet")
	}
	if e.Sys.DryRun() {
		return remote.OpenDir(filepath.Join(e.Cfg.DataDir, "dryroot", "backup-ziel"))
	}
	rc := remote.Config{Type: c.Type, URL: c.URL, Host: c.Host, Port: c.Port, User: c.User, Dir: c.Dir, HostKey: c.HostKey}
	if c.Auth == "key" {
		rc.Key = e.secretB64(secRemoteKey)
		if rc.Key == "" {
			return nil, errors.New("SSH-Schlüssel fehlt in secrets.env – Ziel neu speichern")
		}
	} else {
		rc.Password = e.secretB64(secRemotePw)
	}
	t, err := remote.Open(ctx, rc)
	var u *remote.UnknownHostKey
	if errors.As(err, &u) {
		e.rem.mu.Lock()
		e.rem.seen = u
		e.rem.mu.Unlock()
	}
	return t, err
}

// TestRemoteBackup: verbinden, Ordner anlegen und lesen. fingerprint ≠ "" = Server erst bestätigen.
func (e *Engine) TestRemoteBackup(ctx context.Context) (files int, fingerprint string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	t, err := e.openRemote(ctx)
	if err != nil {
		var u *remote.UnknownHostKey
		if errors.As(err, &u) {
			return 0, u.Fingerprint, nil
		}
		return 0, "", err
	}
	defer t.Close()
	l, err := t.List(ctx)
	return len(l), "", err
}

func (e *Engine) RemoteFiles(ctx context.Context) ([]remote.File, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	t, err := e.openRemote(ctx)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	return t.List(ctx)
}

func (e *Engine) RemoteFile(ctx context.Context, name string) ([]byte, error) {
	if !remote.ValidName(name) {
		return nil, errors.New("ungültiger Dateiname")
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	t, err := e.openRemote(ctx)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	return t.Get(ctx, name)
}

// StartRemoteBackup stößt eine Übertragung im Hintergrund an.
func (e *Engine) StartRemoteBackup(version string) error {
	if e.St.GetSetting(remoteKey, "") == "" {
		return errors.New("Kein externes Ziel eingerichtet")
	}
	e.rem.mu.Lock()
	defer e.rem.mu.Unlock()
	if e.rem.running {
		return errors.New("Eine Sicherung läuft gerade")
	}
	e.rem.running = true
	go func() { _ = e.runRemoteBackup(version, time.Now()) }()
	return nil
}

func (e *Engine) runRemoteBackup(version string, now time.Time) (err error) {
	e.rem.run.Lock()
	defer e.rem.run.Unlock()
	e.rem.mu.Lock()
	e.rem.running = true
	e.rem.mu.Unlock()
	defer func() {
		e.rem.mu.Lock()
		e.rem.running = false
		e.rem.mu.Unlock()
	}()

	s := e.remoteStatus()
	s.Try = now.Unix()
	name, size, warn, err := e.sendRemote(version, now)
	if err != nil {
		s.Fails++
		s.Error = err.Error()
		e.saveRemoteStatus(s)
		// stündlich neuer Versuch, aber nur der erste und dann einer am Tag wird gemeldet
		if s.Fails%24 == 1 {
			e.Log("error", "Externe Sicherung fehlgeschlagen: "+s.Error)
		}
		return err
	}
	s.OK, s.Name, s.Size, s.Error, s.Fails = now.Unix(), name, size, "", 0
	e.saveRemoteStatus(s)
	e.Log("info", fmt.Sprintf("Externe Sicherung übertragen (%s, %d KB)", name, (size+1023)/1024))
	if warn != nil {
		e.Log("warn", "Alte externe Sicherungen aufräumen: "+warn.Error())
	}
	return nil
}

func (e *Engine) sendRemote(version string, now time.Time) (name string, size int64, warn, err error) {
	pw := e.secretB64(secRemoteEnc)
	if pw == "" {
		return "", 0, nil, errors.New("Passwort der Sicherung fehlt in secrets.env – Ziel neu speichern")
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
	defer cancel()
	t, err := e.openRemote(ctx) // erst verbinden: ein falsches Ziel soll keine Arbeit machen
	if err != nil {
		return "", 0, nil, err
	}
	defer t.Close()
	host := e.Setting("server_host")
	data, err := backup.Create(e.Cfg.DataDir, func(p string) error { return e.St.Snapshot(p, false) },
		backup.Manifest{Version: version, Schema: store.SchemaVersion(), Host: host}, pw)
	if err != nil {
		return "", 0, nil, err
	}
	name = remote.Name(host, now)
	if err := t.Put(ctx, name, data); err != nil {
		return "", 0, nil, err
	}
	_, warn = remote.Prune(ctx, t, host, e.RemoteBackup().Keep)
	return name, int64(len(data)), warn, nil
}

// autoRemote: stündlich aus RunBackups.
func (e *Engine) autoRemote(version string, now time.Time) {
	c := e.RemoteBackup()
	if !c.Enabled || now.Sub(time.Unix(e.remoteStatus().OK, 0)) < remoteEvery {
		return
	}
	_ = e.runRemoteBackup(version, now)
}

// remoteAttention: Hinweis, wenn die externe Sicherung nicht läuft ("" = alles gut).
func (e *Engine) remoteAttention(now time.Time) (level, title, detail string) {
	c := e.RemoteBackup()
	if !c.Enabled {
		return "", "", ""
	}
	s := e.remoteStatus()
	last := "Noch keine Sicherung übertragen."
	if s.OK > 0 {
		last = "Letzte erfolgreiche: " + time.Unix(s.OK, 0).Format("02.01.2006 15:04") + "."
	}
	stale := now.Sub(time.Unix(max(s.OK, s.Since), 0)) > remoteStale
	if s.Error == "" && !stale {
		return "", "", ""
	}
	level = "warn"
	if stale {
		level = "error"
	}
	return level, "Externe Sicherung fehlgeschlagen", clip(strings.TrimSpace(s.Error+" "+last), 300)
}
