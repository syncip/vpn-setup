package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"vpnpanel/internal/engine"
	"vpnpanel/internal/store"
	"vpnpanel/internal/system"
)

// Externe Sicherung über die API: ändern und herunterladen nur mit Passwort, Geheimnisse kommen nie zurück.
func TestRemoteBackupAPI(t *testing.T) {
	const pw, target, enc = "geheimes-passwort-1", "ziel-kennwort-7", "sicherungs-kennwort-9"
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := engine.New(st, &system.Dry{Root: filepath.Join(dir, "dryroot")}, engine.Config{PanelBackend: "127.0.0.1:8480", DataDir: dir})
	a := New(e, nil, false, "0.15.0")
	h, _ := HashPassword(pw)
	if err := st.SaveAdmin(&store.Admin{Username: "admin", PassHash: h}); err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: a.Handler()}

	// ohne Anmeldung geht nichts
	for _, r := range [][2]string{{"GET", ""}, {"PUT", ""}, {"DELETE", ""}, {"POST", "/test"}, {"POST", "/host"}, {"POST", "/run"}, {"GET", "/files"}, {"POST", "/files/x/download"}} {
		if code, _ := c.do(r[0], "/api/backup/remote"+r[1], map[string]string{}); code != http.StatusUnauthorized {
			t.Errorf("%s %s ohne Anmeldung: %d", r[0], r[1], code)
		}
	}
	if code, b := c.do("POST", "/api/auth/login", map[string]string{"username": "admin", "password": pw}); code != 200 {
		t.Fatalf("Anmeldung: %d %s", code, b)
	}

	type info struct {
		Configured, Running bool
		State               struct {
			OK    int64
			Error string
		}
	}
	get := func() (i info) {
		t.Helper()
		code, b := c.do("GET", "/api/backup/remote", nil)
		if code != 200 {
			t.Fatalf("Zustand: %d %s", code, b)
		}
		if bytes.Contains(b, []byte(target)) || bytes.Contains(b, []byte(enc)) {
			t.Fatal("Geheimnis in der Antwort")
		}
		_ = json.Unmarshal(b, &i)
		return
	}
	in := map[string]any{
		"config":   map[string]any{"enabled": true, "type": "webdav", "url": "https://cloud.example.org/dav", "user": "nas", "dir": "vpn", "keep": 3},
		"password": target, "encrypt": enc,
	}
	for _, cur := range []string{"", "falsch"} {
		in["current"] = cur
		if code, _ := c.do("PUT", "/api/backup/remote", in); code != 400 {
			t.Fatalf("Ziel mit Passwort %q geändert: %d", cur, code)
		}
	}
	if get().Configured {
		t.Fatal("Ziel trotz abgelehnter Änderung gespeichert")
	}
	in["current"] = pw
	if code, b := c.do("PUT", "/api/backup/remote", in); code != 200 {
		t.Fatalf("Speichern: %d %s", code, b)
	}
	if code, b := c.do("POST", "/api/backup/remote/test", nil); code != 200 {
		t.Fatalf("Prüfen: %d %s", code, b)
	}
	if code, b := c.do("POST", "/api/backup/remote/run", nil); code != 200 {
		t.Fatalf("Start: %d %s", code, b)
	}
	i := get()
	for n := 0; n < 200 && (i.Running || i.State.OK == 0) && i.State.Error == ""; n++ {
		time.Sleep(50 * time.Millisecond)
		i = get()
	}
	if i.State.OK == 0 || i.State.Error != "" {
		t.Fatalf("Übertragung: %+v", i)
	}
	_, b := c.do("GET", "/api/backup/remote/files", nil)
	var l struct {
		Files []struct {
			Name string
			Size int64
		}
	}
	_ = json.Unmarshal(b, &l)
	if len(l.Files) != 1 {
		t.Fatalf("Dateien: %s", b)
	}
	path := "/api/backup/remote/files/" + l.Files[0].Name + "/download"
	if code, _ := c.do("POST", path, map[string]string{"current": "falsch"}); code != 400 {
		t.Fatalf("Download mit falschem Passwort: %d", code)
	}
	code, b := c.do("POST", path, map[string]string{"current": pw})
	if code != 200 || int64(len(b)) != l.Files[0].Size {
		t.Fatalf("Download: %d, %d Bytes", code, len(b))
	}
	if code, _ := c.do("POST", "/api/backup/remote/files/..%2F..%2Fpanel.db/download", map[string]string{"current": pw}); code == 200 {
		t.Fatal("Datei außerhalb des Ziels geliefert")
	}
	if code, _ := c.do("DELETE", "/api/backup/remote", nil); code != 200 || get().Configured {
		t.Fatal("Entfernen hat nicht gewirkt")
	}
}
