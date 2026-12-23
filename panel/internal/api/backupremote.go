package api

// Externe Sicherung (engine/backupremote.go). Ziel ändern und Dateien herunterladen nur mit Passwort
// und ggf. 2FA-Code – wer das Ziel bestimmt, bekommt den ganzen Stand des Panels.

import (
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"time"

	"vpnpanel/internal/engine"
)

func (a *API) remoteInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.E.RemoteBackupInfo())
}

type remoteInput struct {
	Config        engine.RemoteBackup
	Password      string // Zugang zum Ziel
	Encrypt       string // Passwort der Dateien
	Current, Code string
}

func (p *remoteInput) creds() (string, string) { return p.Current, p.Code }

func (a *API) remoteSave(w http.ResponseWriter, r *http.Request) {
	var in remoteInput
	adm, ok := a.confirmed(w, r, &in)
	if !ok {
		return
	}
	if err := a.E.SetRemoteBackup(in.Config, in.Password, in.Encrypt); err != nil {
		errJSON(w, http.StatusBadRequest, err.Error())
		return
	}
	msg := fmt.Sprintf("Ziel der externen Sicherung geändert von %s (%s)", adm.Username, a.clientIP(r))
	a.E.Log("warn", msg)
	a.E.Notify("backup", "remote:"+strconv.FormatInt(time.Now().Unix(), 10), "Ziel der externen Sicherung geändert", msg+".")
	writeJSON(w, a.E.RemoteBackupInfo())
}

func (a *API) remoteRemove(w http.ResponseWriter, r *http.Request) {
	if err := a.E.RemoveRemoteBackup(); err != nil {
		fail(w, err)
		return
	}
	msg := fmt.Sprintf("Externe Sicherung entfernt von %s (%s)", adminOf(r).Username, a.clientIP(r))
	a.E.Log("warn", msg)
	a.E.Notify("backup", "remote:"+strconv.FormatInt(time.Now().Unix(), 10), "Externe Sicherung entfernt", msg+".")
	writeJSON(w, a.E.RemoteBackupInfo())
}

// remoteTest: {files} oder {fingerprint} (Server muss erst bestätigt werden).
func (a *API) remoteTest(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute))
	n, fp, err := a.E.TestRemoteBackup(r.Context())
	if err != nil {
		errJSON(w, http.StatusUnprocessableEntity, err.Error()) // 422: siehe notifyTest
		return
	}
	writeJSON(w, map[string]any{"files": n, "fingerprint": fp})
}

func (a *API) remoteHost(w http.ResponseWriter, r *http.Request) {
	var in struct{ Fingerprint string }
	if err := readJSON(r, &in); err != nil {
		fail(w, err)
		return
	}
	if err := a.E.ConfirmRemoteHost(in.Fingerprint); err != nil {
		errJSON(w, http.StatusConflict, err.Error())
		return
	}
	a.E.Log("info", fmt.Sprintf("Server der externen Sicherung bestätigt von %s (%s)", adminOf(r).Username, in.Fingerprint))
	writeJSON(w, a.E.RemoteBackupInfo())
}

func (a *API) remoteRun(w http.ResponseWriter, r *http.Request) {
	if err := a.E.StartRemoteBackup(a.Version); err != nil {
		errJSON(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, a.E.RemoteBackupInfo())
}

func (a *API) remoteFiles(w http.ResponseWriter, r *http.Request) {
	l, err := a.E.RemoteFiles(r.Context())
	if err != nil {
		errJSON(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, map[string]any{"files": l})
}

func (a *API) remoteDownload(w http.ResponseWriter, r *http.Request) {
	adm, ok := a.confirmed(w, r, nil)
	if !ok {
		return
	}
	name := r.PathValue("name")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	data, err := a.E.RemoteFile(r.Context(), name)
	if err != nil {
		errJSON(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	msg := fmt.Sprintf("Externe Sicherung %s heruntergeladen von %s (%s)", name, adm.Username, a.clientIP(r))
	a.E.Log("warn", msg)
	a.E.Notify("backup", "export:"+strconv.FormatInt(time.Now().Unix(), 10), "Sicherung heruntergeladen", msg+".")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}
