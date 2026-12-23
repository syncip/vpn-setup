package remote

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"syscall"
	"time"
)

type davTarget struct {
	c    Config
	base *url.URL // Ordner der Sicherungen, endet mit /
	cl   *http.Client
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10") // auch Tailscale

func privateAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// CheckURL prüft die WebDAV-Adresse.
func CheckURL(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("WebDAV-Adresse: vollständige Adresse mit https://")
	}
	if u.User != nil {
		return nil, errors.New("WebDAV-Adresse: Benutzername und Passwort in die eigenen Felder eintragen")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("WebDAV-Adresse: ohne „?“ und „#“")
	}
	return u, nil
}

func openWebDAV(ctx context.Context, c Config) (Target, error) {
	u, err := CheckURL(c.URL)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: dialTimeout}
	if u.Scheme == "http" {
		// Das Passwort ginge im Klartext übers Netz: ohne TLS nur zu Adressen im eigenen Netz
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !privateAddr(ap.Addr()) {
				return errors.New("ohne Verschlüsselung (http://) nur zu Adressen im eigenen Netz – bitte https:// verwenden")
			}
			return nil
		}
	}
	t := &davTarget{c: c, cl: &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: dialTimeout, ResponseHeaderTimeout: 5 * time.Minute, ForceAttemptHTTP2: true},
		// keine Weiterleitungen: sonst gingen Zugangsdaten und Daten an eine andere Adresse
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	b := *u
	b.Path = strings.TrimSuffix(b.Path, "/") + "/"
	b.RawPath = ""
	t.base = &b
	for _, seg := range strings.Split(strings.Trim(cleanDir(c.Dir), "/"), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, errors.New("Ordner: ohne „..“")
		}
		n := *t.base
		n.Path += seg + "/"
		t.base = &n
		// schon vorhandene Ordner melden je nach Server 405, 301 oder 409
		res, err := t.do(ctx, "MKCOL", n.String(), nil, nil)
		if err != nil {
			return nil, err
		}
		res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden && !t.exists(ctx) {
			return nil, davErr("Ordner anlegen", res.StatusCode)
		}
	}
	if _, err := t.List(ctx); err != nil { // Zugang und Ordner prüfen
		return nil, err
	}
	return t, nil
}

func (t *davTarget) do(ctx context.Context, method, u string, body []byte, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if t.c.User != "" || t.c.Password != "" {
		req.SetBasicAuth(t.c.User, t.c.Password)
	}
	req.Header.Set("User-Agent", "vpnpanel")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := t.cl.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("Verbindung zu %s: %w", t.base.Host, err)
	}
	return res, nil
}

func davErr(what string, code int) error {
	why := http.StatusText(code)
	switch code {
	case 401:
		why = "Benutzername oder Passwort falsch"
	case 403:
		why = "keine Berechtigung"
	case 404, 409:
		why = "Ordner nicht gefunden – Adresse prüfen"
	case 405:
		why = "die Adresse ist kein WebDAV-Ordner"
	case 507:
		why = "kein Speicherplatz mehr am Ziel"
	case 301, 302, 303, 307, 308:
		why = "der Server leitet auf eine andere Adresse um – bitte die endgültige Adresse eintragen"
	}
	return fmt.Errorf("%s: %s (HTTP %d)", what, why, code)
}

func (t *davTarget) url(name string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("ungültiger Dateiname %q", name)
	}
	return t.base.String() + name, nil
}

func (t *davTarget) Put(ctx context.Context, name string, data []byte) error {
	u, err := t.url(name)
	if err != nil {
		return err
	}
	res, err := t.do(ctx, http.MethodPut, u, data, map[string]string{"Content-Type": "application/octet-stream"})
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode/100 != 2 {
		return davErr("Hochladen", res.StatusCode)
	}
	fs, err := t.List(ctx)
	if err != nil {
		return err
	}
	for _, f := range fs {
		if f.Name == name {
			if f.Size == int64(len(data)) {
				return nil
			}
			_ = t.Delete(ctx, name)
			return fmt.Errorf("unvollständig hochgeladen (%d von %d Byte)", f.Size, len(data))
		}
	}
	return errors.New("die Datei ist nach dem Hochladen nicht am Ziel")
}

type davList struct {
	XMLName   xml.Name `xml:"DAV: multistatus"`
	Responses []struct {
		Href  string `xml:"DAV: href"`
		Props []struct {
			Prop struct {
				Size int64  `xml:"DAV: getcontentlength"`
				Mod  string `xml:"DAV: getlastmodified"`
				Type struct {
					Dir *struct{} `xml:"DAV: collection"`
				} `xml:"DAV: resourcetype"`
			} `xml:"DAV: prop"`
			Status string `xml:"DAV: status"`
		} `xml:"DAV: propstat"`
	} `xml:"DAV: response"`
}

const propfind = `<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><getcontentlength/><getlastmodified/><resourcetype/></prop></propfind>`

func (t *davTarget) exists(ctx context.Context) bool {
	_, err := t.List(ctx)
	return err == nil
}

func (t *davTarget) List(ctx context.Context) ([]File, error) {
	res, err := t.do(ctx, "PROPFIND", t.base.String(), []byte(propfind), map[string]string{"Depth": "1", "Content-Type": "application/xml"})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusMultiStatus {
		return nil, davErr("Ordner lesen", res.StatusCode)
	}
	var l davList
	if err := xml.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&l); err != nil {
		return nil, fmt.Errorf("Antwort des WebDAV-Servers unverständlich: %w", err)
	}
	var out []File
	for _, r := range l.Responses {
		h, err := url.Parse(r.Href)
		if err != nil {
			continue
		}
		f := File{Name: path.Base(h.Path)}
		dir := false
		for _, p := range r.Props {
			if p.Status != "" && !strings.Contains(p.Status, " 200") {
				continue
			}
			f.Size = max(f.Size, p.Prop.Size)
			dir = dir || p.Prop.Type.Dir != nil
			if ts, err := http.ParseTime(p.Prop.Mod); err == nil {
				f.Time = ts.Unix()
			}
		}
		if !dir {
			out = append(out, f)
		}
	}
	return keepValid(out), nil
}

func (t *davTarget) Get(ctx context.Context, name string) ([]byte, error) {
	u, err := t.url(name)
	if err != nil {
		return nil, err
	}
	res, err := t.do(ctx, http.MethodGet, u, nil, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, davErr("Herunterladen", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxDownload+1))
	if err == nil && len(b) > maxDownload {
		err = errors.New("Datei zu groß")
	}
	return b, err
}

func (t *davTarget) Delete(ctx context.Context, name string) error {
	u, err := t.url(name)
	if err != nil {
		return err
	}
	res, err := t.do(ctx, http.MethodDelete, u, nil, nil)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode/100 != 2 && res.StatusCode != http.StatusNotFound {
		return davErr("Löschen", res.StatusCode)
	}
	return nil
}

func (t *davTarget) Close() error {
	t.cl.CloseIdleConnections()
	return nil
}
