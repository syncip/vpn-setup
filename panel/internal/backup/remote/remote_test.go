package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/webdav"
)

// roundtrip: hochladen, auflisten, lesen, aufräumen – für jedes Ziel gleich.
func roundtrip(t *testing.T, tg Target) {
	t.Helper()
	ctx := t.Context()
	data := bytes.Repeat([]byte("sicherung"), 100_000) // mehrere Blöcke und Fenster
	base := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	for i := range 5 {
		if err := tg.Put(ctx, Name("VPN.example.org", base.AddDate(0, 0, i)), data); err != nil {
			t.Fatal(err)
		}
	}
	other := Name("anderer.example.org", base)
	if err := tg.Put(ctx, other, []byte("x")); err != nil {
		t.Fatal(err)
	}
	n, err := Prune(ctx, tg, "vpn.example.org", 2)
	if err != nil || n != 3 {
		t.Fatalf("aufgeräumt: %d %v", n, err)
	}
	l, err := tg.List(ctx)
	if err != nil || len(l) != 3 {
		t.Fatalf("Liste: %v %v", l, err)
	}
	names := ""
	for _, f := range l {
		names += f.Name + " "
		if f.Name != other && f.Size != int64(len(data)) {
			t.Fatalf("Größe %d", f.Size)
		}
	}
	newest := Name("vpn.example.org", base.AddDate(0, 0, 4))
	if !strings.Contains(names, newest) || !strings.Contains(names, other) {
		t.Fatalf("falsche Dateien behalten: %s", names)
	}
	got, err := tg.Get(ctx, newest)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("gelesen: %d Byte, %v", len(got), err)
	}
	for _, bad := range []string{"../x.vpnbak", "vpnpanel-a/../b-20261201-030000.vpnbak", "panel.db"} {
		if tg.Put(ctx, bad, nil) == nil || tg.Delete(ctx, bad) == nil {
			t.Fatalf("Name %q angenommen", bad)
		}
	}
}

func TestDir(t *testing.T) {
	d, err := OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	roundtrip(t, d)
}

// ---------- WebDAV ----------

func TestWebDAV(t *testing.T) {
	h := &webdav.Handler{FileSystem: webdav.NewMemFS(), LockSystem: webdav.NewMemLS()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "me" || p != "geheim" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/weg/" {
			http.Redirect(w, r, "http://127.0.0.1:1/", 307)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := Config{Type: TypeWebDAV, URL: srv.URL, User: "me", Password: "geheim", Dir: "vpn sicherung/täglich"}
	for range 2 { // beim zweiten Mal gibt es die Ordner schon
		tg, err := Open(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		tg.Close()
	}
	tg, _ := Open(t.Context(), c)
	roundtrip(t, tg)

	c.Password = "falsch"
	if _, err := Open(t.Context(), c); err == nil || !strings.Contains(err.Error(), "Passwort falsch") {
		t.Fatalf("falsches Passwort: %v", err)
	}
	c.Password, c.Dir, c.URL = "geheim", "", srv.URL+"/weg"
	if _, err := Open(t.Context(), c); err == nil || !strings.Contains(err.Error(), "leitet") {
		t.Fatalf("Weiterleitung: %v", err)
	}
}

func TestPlainHTTPOnlyPrivate(t *testing.T) {
	for a, want := range map[string]bool{"192.168.1.5": true, "100.64.3.2": true, "127.0.0.1": true, "fd10::1": true, "1.1.1.1": false, "::ffff:8.8.8.8": false, "2001:db8::1": false} {
		if privateAddr(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: erwartet %v", a, want)
		}
	}
	for _, u := range []string{"ftp://x/", "nas/dav", "https://u:p@x/", "https://x/?a=1"} {
		if _, err := CheckURL(u); err == nil {
			t.Errorf("%s angenommen", u)
		}
	}
	if _, err := Open(t.Context(), Config{Type: TypeWebDAV, URL: "http://1.1.1.1/"}); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Errorf("Klartext nach außen: %v", err)
	}
}

// ---------- SFTP ----------

type sftpSrv struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
	short bool // schneidet Dateien ab
}

func newSigner(t *testing.T) ssh.Signer {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *sftpSrv) listen(t *testing.T, host ssh.Signer, client ssh.PublicKey) (port int, tries *int) {
	tries = new(int)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			*tries++
			if c.User() == "me" && string(p) == "geheim" {
				return nil, nil
			}
			return nil, errors.New("nein")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if client != nil && bytes.Equal(k.Marshal(), client.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("nein")
		},
	}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rq, _ := nc.Accept()
					go func() {
						for r := range rq {
							_ = r.Reply(r.Type == "subsystem", nil)
						}
					}()
					go s.serve(ch)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, tries
}

func (s *sftpSrv) serve(ch ssh.Channel) {
	defer ch.Close()
	t := &sftpTarget{in: ch, out: ch}
	listed := map[string]bool{}
	for {
		typ, b, err := t.read()
		if err != nil {
			return
		}
		r := &reader{b: b}
		id := r.u32()
		if typ == fxInit {
			_ = t.write([]byte{fxVersion, 0, 0, 0, 3})
			continue
		}
		reply := func(k byte, args ...any) { t.id = id - 1; _ = t.send(k, args...) }
		status := func(c uint32) { reply(fxStatus, c, "", "") }
		s.mu.Lock()
		p := r.str()
		switch typ {
		case fxStat:
			if d, ok := s.files[p]; ok {
				reply(fxAttrs, uint32(1), uint64(len(d)))
			} else if s.dirs[p] {
				reply(fxAttrs, uint32(4), uint32(0o040755))
			} else {
				status(fxNoFile)
			}
		case fxMkdir:
			if par := path.Dir(p); par != "." && !s.dirs[par] {
				status(fxNoFile)
			} else {
				s.dirs[p] = true
				status(fxOK)
			}
		case fxOpen:
			if r.u32()&2 != 0 {
				s.files[p] = nil
			} else if _, ok := s.files[p]; !ok {
				status(fxNoFile)
				break
			}
			reply(fxHandle, p)
		case fxOpendir:
			listed[p] = false
			reply(fxHandle, p)
		case fxClose:
			status(fxOK)
		case fxWrite:
			off := int(r.u64())
			d := r.str()
			f := s.files[p]
			if need := off + len(d); len(f) < need {
				f = append(f, make([]byte, need-len(f))...)
			}
			copy(f[off:], d)
			if s.short && len(f) > 10 {
				f = f[:10]
			}
			s.files[p] = f
			status(fxOK)
		case fxRead:
			off, n := int(r.u64()), int(r.u32())
			f := s.files[p]
			if off >= len(f) {
				status(fxEOF)
			} else {
				reply(fxData, f[off:min(off+n, len(f))])
			}
		case fxReaddir:
			if listed[p] {
				status(fxEOF)
				break
			}
			listed[p] = true
			b := []byte{}
			n := uint32(1)
			str := func(x string) { b = append(binary.BigEndian.AppendUint32(b, uint32(len(x))), x...) }
			str("..")
			str("")
			b = binary.BigEndian.AppendUint32(b, 4)
			b = binary.BigEndian.AppendUint32(b, 0o040755)
			for f, d := range s.files {
				if path.Dir(f) == p {
					n++
					str(path.Base(f))
					str("-rw")
					b = binary.BigEndian.AppendUint32(b, 1|8)
					b = binary.BigEndian.AppendUint64(b, uint64(len(d)))
					b = binary.BigEndian.AppendUint64(b, 1_800_000_000)
				}
			}
			h := binary.BigEndian.AppendUint32([]byte{fxNam}, id)
			_ = t.write(append(binary.BigEndian.AppendUint32(h, n), b...))
		case fxRename:
			s.files[r.str()] = s.files[p]
			delete(s.files, p)
			status(fxOK)
		case fxRemove:
			delete(s.files, p)
			status(fxOK)
		default:
			status(8)
		}
		s.mu.Unlock()
	}
}

func TestSFTP(t *testing.T) {
	host := newSigner(t)
	priv, err := NewKey("test")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := PublicKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	ck, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	s := &sftpSrv{files: map[string][]byte{}, dirs: map[string]bool{}}
	port, tries := s.listen(t, host, ck)
	c := Config{Type: TypeSFTP, Host: "127.0.0.1", Port: port, User: "me", Password: "geheim", Dir: "a/b"}
	open := func(c Config) (Target, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		t.Cleanup(cancel)
		return Open(ctx, c)
	}

	// unbekannter Server: Fingerabdruck melden, kein Passwort schicken
	var u *UnknownHostKey
	if _, err := open(c); !errors.As(err, &u) || u.Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Fatalf("unbekannter Server: %v", err)
	}
	c.HostKey = string(ssh.MarshalAuthorizedKey(newSigner(t).PublicKey()))
	if _, err := open(c); err == nil || !strings.Contains(err.Error(), "geändert") {
		t.Fatalf("falscher Server: %v", err)
	}
	if *tries != 0 {
		t.Fatal("Passwort an unbestätigten Server geschickt")
	}

	c.HostKey = u.Key
	tg, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip(t, tg)
	tg.Close()

	k := c
	k.Password, k.Key = "", priv
	tg, err = open(k)
	if err != nil {
		t.Fatalf("Schlüssel: %v", err)
	}
	s.mu.Lock()
	s.short = true
	s.mu.Unlock()
	n := Name("kurz", time.Now())
	if err := tg.Put(t.Context(), n, bytes.Repeat([]byte("x"), 1000)); err == nil || !strings.Contains(err.Error(), "unvollständig") {
		t.Fatalf("halbe Datei: %v", err)
	}
	s.mu.Lock()
	for f := range s.files {
		if strings.Contains(f, "kurz") {
			t.Errorf("Rest bleibt liegen: %s", f)
		}
	}
	s.mu.Unlock()
	tg.Close()

	c.Password = "falsch"
	if _, err := open(c); err == nil || !strings.Contains(err.Error(), "Anmeldung abgelehnt") {
		t.Fatalf("falsches Passwort: %v", err)
	}
}
