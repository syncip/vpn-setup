package engine

import (
	"os"
	"strings"
	"testing"
	"time"

	"vpnpanel/internal/backup"
	"vpnpanel/internal/backup/remote"
	"vpnpanel/internal/store"
)

func TestRemoteBackup(t *testing.T) {
	e, _ := newTest(t)
	_ = e.St.SetSetting("server_host", "vpn.example.org")
	_ = e.St.SaveAdmin(&store.Admin{Username: "a", PassHash: "x"})
	c := RemoteBackup{Enabled: true, Type: "webdav", URL: "https://nas.example.org/dav", User: "me", Dir: "x", Keep: 2}
	enc := `"ein sicheres Passwort'` // Anführungszeichen am Rand müssen erhalten bleiben

	if err := e.SetRemoteBackup(c, "pw", ""); err == nil {
		t.Fatal("ohne Passwort der Dateien angenommen")
	}
	if err := e.SetRemoteBackup(c, "pw", "kurz"); err == nil {
		t.Fatal("kurzes Passwort angenommen")
	}
	if err := e.SetRemoteBackup(c, "pw", enc); err != nil {
		t.Fatal(err)
	}
	// nie über die normalen Einstellungen sichtbar oder änderbar
	for k := range e.Settings() {
		if strings.Contains(k, "backup_remote") {
			t.Fatalf("%s in den Einstellungen", k)
		}
	}
	if _, err := ValidateSetting(remoteKey, "{}"); err == nil {
		t.Fatal("Ziel über die Einstellungen änderbar")
	}
	db, _ := os.ReadFile(e.secretsPath())
	if strings.Contains(string(db), "sicheres") {
		t.Fatal("Passwort im Klartext in secrets.env")
	}

	now := time.Now()
	for i := range 3 {
		if err := e.runRemoteBackup("1.0", now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := e.RemoteFiles(t.Context())
	if err != nil || len(l) != 2 {
		t.Fatalf("Dateien: %v %v", l, err)
	}
	data, err := e.RemoteFile(t.Context(), e.remoteStatus().Name)
	if err != nil {
		t.Fatal(err)
	}
	a, err := backup.Open(data, enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Stage(t.TempDir(), a, store.CheckBackupDB); err != nil {
		t.Fatalf("nicht einspielbar: %v", err)
	}
	// heute schon gesichert → der stündliche Lauf tut nichts
	before := e.remoteStatus().Name
	e.autoRemote("1.0", now.Add(5*time.Hour))
	if e.remoteStatus().Name != before {
		t.Fatal("zweimal am selben Tag")
	}
	e.autoRemote("1.0", now.Add(25*time.Hour))
	if e.remoteStatus().Name == before {
		t.Fatal("am nächsten Tag nicht gesichert")
	}
	if lv, _, _ := e.remoteAttention(now.Add(26 * time.Hour)); lv != "" {
		t.Fatal("Hinweis trotz Erfolg")
	}
	if lv, _, _ := e.remoteAttention(now.Add(100 * time.Hour)); lv != "error" {
		t.Fatal("kein Hinweis nach Tagen ohne Sicherung")
	}

	// Fehler: zählen und melden, Erfolg setzt zurück
	_ = e.setSecret(secRemoteEnc, "", "")
	if e.runRemoteBackup("1.0", now) == nil || e.remoteStatus().Fails != 1 {
		t.Fatal("Fehler nicht gezählt")
	}
	if lv, _, _ := e.remoteAttention(now); lv != "warn" {
		t.Fatalf("Hinweis bei Fehler: %q", lv)
	}

	if err := e.RemoveRemoteBackup(); err != nil {
		t.Fatal(err)
	}
	if e.secret(secRemotePw) != "" || e.StartRemoteBackup("1") == nil {
		t.Fatal("nicht vollständig entfernt")
	}
}

func TestRemoteHostKey(t *testing.T) {
	e, _ := newTest(t)
	c := RemoteBackup{Enabled: true, Type: "sftp", Host: "nas.example.org", Port: 22, User: "me", Auth: "key", Keep: 3}
	if err := e.SetRemoteBackup(c, "", "ein sicheres Passwort"); err != nil {
		t.Fatal(err)
	}
	if e.RemoteBackupInfo()["public_key"] == nil {
		t.Fatal("kein öffentlicher Schlüssel")
	}
	e.rem.seen = &remote.UnknownHostKey{Key: "ssh-ed25519 AAAA", Fingerprint: "SHA256:x"}
	if e.ConfirmRemoteHost("SHA256:y") == nil {
		t.Fatal("falscher Fingerabdruck angenommen")
	}
	if err := e.ConfirmRemoteHost("SHA256:x"); err != nil {
		t.Fatal(err)
	}
	c.Keep = 5
	_ = e.SetRemoteBackup(c, "", "")
	if e.RemoteBackup().HostKey == "" {
		t.Fatal("Bestätigung bei gleichem Server verloren")
	}
	c.Host = "anders.example.org"
	_ = e.SetRemoteBackup(c, "", "")
	if e.RemoteBackup().HostKey != "" {
		t.Fatal("Bestätigung gilt für fremden Server")
	}
}
