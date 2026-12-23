// Package remote legt fertige (verschlüsselte) Sicherungen auf einem anderen Rechner ab:
// WebDAV (Nextcloud, NAS, Storage Box) oder SFTP. Das Ziel sieht nur verschlüsselte Dateien.
package remote

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	TypeWebDAV = "webdav"
	TypeSFTP   = "sftp"

	maxDownload = 512 << 20
	dialTimeout = 15 * time.Second
)

// Config: Ziel samt Zugangsdaten (die Geheimnisse kommen aus secrets.env).
type Config struct {
	Type     string
	URL      string // WebDAV: Adresse des Ordners
	Host     string // SFTP
	Port     int
	User     string
	Dir      string // Ordner am Ziel, wird bei Bedarf angelegt
	Password string
	Key      string // SFTP: privater Schlüssel (PEM), statt Passwort
	HostKey  string // SFTP: bestätigter Schlüssel des Servers (authorized_keys-Format)
}

// File: eine Sicherung am Ziel.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Time int64  `json:"time"`
}

// Target: ein geöffnetes Ziel. Put prüft nach dem Hochladen die Größe.
type Target interface {
	Put(ctx context.Context, name string, data []byte) error
	List(ctx context.Context) ([]File, error)
	Get(ctx context.Context, name string) ([]byte, error)
	Delete(ctx context.Context, name string) error
	Close() error
}

// Open verbindet zum Ziel und legt den Ordner an.
func Open(ctx context.Context, c Config) (Target, error) {
	switch c.Type {
	case TypeWebDAV:
		return openWebDAV(ctx, c)
	case TypeSFTP:
		return openSFTP(ctx, c)
	}
	return nil, errors.New("Art des Ziels: webdav oder sftp")
}

// ---------- Dateinamen ----------

var nameRe = regexp.MustCompile(`^vpnpanel-[a-z0-9.-]{1,80}-[0-9]{8}-[0-9]{6}\.vpnbak$`)

// ValidName: nur Namen, die das Panel selbst vergibt (kein Pfad).
func ValidName(n string) bool { return nameRe.MatchString(n) && !strings.Contains(n, "..") }

func prefix(host string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(host) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			b.WriteRune(r)
		}
	}
	h := strings.Trim(b.String(), ".-")
	if len(h) > 80 {
		h = h[:80]
	}
	if h == "" {
		h = "server"
	}
	return "vpnpanel-" + h + "-"
}

// Name: Dateiname für eine Sicherung dieses Servers.
func Name(host string, t time.Time) string {
	return prefix(host) + t.UTC().Format("20060102-150405") + ".vpnbak"
}

// own: gehört die Datei zu diesem Server? (mehrere Panels dürfen denselben Ordner nutzen)
func own(host, name string) bool {
	rest, ok := strings.CutPrefix(name, prefix(host))
	return ok && ValidName(name) && len(rest) == len("20060102-150405.vpnbak")
}

// Prune löscht die ältesten Sicherungen dieses Servers über keep hinaus; fremde Dateien bleiben.
func Prune(ctx context.Context, t Target, host string, keep int) (int, error) {
	if keep < 1 {
		return 0, nil
	}
	all, err := t.List(ctx)
	if err != nil {
		return 0, err
	}
	var names []string
	for _, f := range all {
		if own(host, f.Name) {
			names = append(names, f.Name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names))) // Zeit steht im Namen
	n := 0
	for i := keep; i < len(names); i++ {
		if err := t.Delete(ctx, names[i]); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func cleanDir(d string) string {
	d = strings.TrimSpace(strings.ReplaceAll(d, "\\", "/"))
	if d == "" {
		return ""
	}
	return path.Clean(d)
}

// keepValid filtert auf eigene Dateinamen und sortiert neueste zuerst.
func keepValid(in []File) []File {
	out := []File{}
	for _, f := range in {
		if ValidName(f.Name) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Time != out[j].Time {
			return out[i].Time > out[j].Time
		}
		return out[i].Name > out[j].Name
	})
	return out
}

// ---------- Ordner auf diesem Rechner (nur Testmodus) ----------

type dirTarget struct{ dir string }

// OpenDir: Ziel im Testmodus – ein Ordner statt eines fremden Rechners.
func OpenDir(dir string) (Target, error) {
	return dirTarget{dir}, os.MkdirAll(dir, 0o700)
}

func (d dirTarget) file(name string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("ungültiger Dateiname %q", name)
	}
	return filepath.Join(d.dir, name), nil
}
func (d dirTarget) Put(_ context.Context, name string, data []byte) error {
	f, err := d.file(name)
	if err != nil {
		return err
	}
	return os.WriteFile(f, data, 0o600)
}
func (d dirTarget) List(context.Context) ([]File, error) {
	ents, err := os.ReadDir(d.dir)
	if err != nil {
		return nil, err
	}
	var out []File
	for _, e := range ents {
		if i, err := e.Info(); err == nil && !e.IsDir() {
			out = append(out, File{e.Name(), i.Size(), i.ModTime().Unix()})
		}
	}
	return keepValid(out), nil
}
func (d dirTarget) Get(_ context.Context, name string) ([]byte, error) {
	f, err := d.file(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(f)
}
func (d dirTarget) Delete(_ context.Context, name string) error {
	f, err := d.file(name)
	if err != nil {
		return err
	}
	return os.Remove(f)
}
func (d dirTarget) Close() error { return nil }
