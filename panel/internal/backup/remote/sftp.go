package remote

// Kleiner SFTP-Client (Protokollversion 3) auf golang.org/x/crypto/ssh – nur, was Sicherungen brauchen:
// Ordner anlegen, auflisten, schreiben, lesen, umbenennen, löschen.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// UnknownHostKey: der Server ist noch nicht bestätigt. Key gehört nach Prüfung in Config.HostKey.
type UnknownHostKey struct {
	Key         string // authorized_keys-Format
	Fingerprint string
}

func (e *UnknownHostKey) Error() string {
	return "Server noch nicht bestätigt, Fingerabdruck " + e.Fingerprint
}

// NewKey erzeugt ein Schlüsselpaar für die Anmeldung per SFTP.
func NewKey(comment string) (private string, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	b, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(b)), nil
}

// PublicKey: Zeile für authorized_keys am Ziel.
func PublicKey(private, comment string) (string, error) {
	s, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		return "", errors.New("SSH-Schlüssel unlesbar")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment, nil
}

// Fingerprint eines Server-Schlüssels im authorized_keys-Format.
func Fingerprint(line string) (string, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", errors.New("Schlüssel des Servers unlesbar")
	}
	return ssh.FingerprintSHA256(k), nil
}

type sftpTarget struct {
	conn net.Conn
	cl   *ssh.Client
	in   io.WriteCloser
	out  io.Reader
	id   uint32
	dir  string
	stop func() bool
}

func openSFTP(ctx context.Context, c Config) (_ Target, err error) {
	cfg := &ssh.ClientConfig{User: c.User, Timeout: dialTimeout, ClientVersion: "SSH-2.0-vpnpanel"}
	if c.Key != "" {
		s, err := ssh.ParsePrivateKey([]byte(c.Key))
		if err != nil {
			return nil, errors.New("SSH-Schlüssel unlesbar")
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(s)}
	} else {
		pw := c.Password
		cfg.Auth = []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, q []string, echo []bool) ([]string, error) {
			a := make([]string, len(q))
			for i := range q {
				if !echo[i] {
					a[i] = pw
				}
			}
			return a, nil
		})}
	}
	var known ssh.PublicKey
	if c.HostKey != "" {
		known, _, _, _, err = ssh.ParseAuthorizedKey([]byte(c.HostKey))
		if err != nil {
			return nil, errors.New("gespeicherter Schlüssel des Servers unlesbar")
		}
		// dieselbe Schlüsselart verlangen, sonst meldet sich der Server womöglich mit einem anderen
		cfg.HostKeyAlgorithms = []string{known.Type()}
		if known.Type() == ssh.KeyAlgoRSA {
			cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
	}
	// Der Schlüssel wird vor der Anmeldung geprüft: an einen unbekannten Server geht kein Passwort.
	var hostErr error
	cfg.HostKeyCallback = func(_ string, _ net.Addr, k ssh.PublicKey) error {
		switch {
		case known == nil:
			hostErr = &UnknownHostKey{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), Fingerprint: ssh.FingerprintSHA256(k)}
		case !bytes.Equal(known.Marshal(), k.Marshal()):
			hostErr = fmt.Errorf("der Schlüssel des Servers hat sich geändert (jetzt %s) – nichts übertragen. Bei einem neu aufgesetzten Server neu bestätigen", ssh.FingerprintSHA256(k))
		}
		return hostErr
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("Verbindung zu %s: %w", addr, err)
	}
	t := &sftpTarget{conn: conn, dir: cleanDir(c.Dir)}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	t.stop = context.AfterFunc(ctx, func() { conn.Close() })
	defer func() {
		if err != nil {
			t.Close()
		}
	}()
	hs := time.AfterFunc(2*dialTimeout, func() { conn.Close() }) // Handschlag hängt nicht bis zum Ende der Frist
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	hs.Stop()
	if err != nil {
		if hostErr != nil {
			return nil, hostErr
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, errors.New("Anmeldung abgelehnt – Benutzername, Passwort bzw. SSH-Schlüssel prüfen")
		}
		if known != nil && strings.Contains(err.Error(), "no common algorithm for host key") {
			return nil, errors.New("der Schlüssel des Servers hat sich geändert (andere Schlüsselart) – nichts übertragen")
		}
		return nil, fmt.Errorf("SSH: %w", err)
	}
	t.cl = ssh.NewClient(cc, chans, reqs)
	s, err := t.cl.NewSession()
	if err != nil {
		return nil, fmt.Errorf("SSH: %w", err)
	}
	if t.in, err = s.StdinPipe(); err != nil {
		return nil, err
	}
	if t.out, err = s.StdoutPipe(); err != nil {
		return nil, err
	}
	if err = s.RequestSubsystem("sftp"); err != nil {
		return nil, errors.New("der Server bietet kein SFTP an")
	}
	if err = t.write([]byte{fxInit, 0, 0, 0, 3}); err != nil {
		return nil, err
	}
	typ, _, err := t.read()
	if err != nil {
		return nil, fmt.Errorf("SFTP: %w", err)
	}
	if typ != fxVersion {
		return nil, errors.New("SFTP: unerwartete Antwort")
	}
	if err = t.mkdirAll(); err != nil {
		return nil, err
	}
	return t, nil
}

// ---------- Protokoll ----------

const (
	fxInit, fxVersion                 = 1, 2
	fxOpen, fxClose, fxRead, fxWrite  = 3, 4, 5, 6
	fxOpendir, fxReaddir, fxRemove    = 11, 12, 13
	fxMkdir, fxStat, fxRename         = 14, 17, 18
	fxStatus, fxHandle, fxData, fxNam = 101, 102, 103, 104
	fxAttrs                           = 105

	fxOK, fxEOF, fxNoFile, fxDenied = 0, 1, 2, 3

	sftpChunk  = 32 << 10
	sftpWindow = 16      // so viele Schreibaufträge gleichzeitig
	sftpMaxPkt = 1 << 20 // größte angenommene Antwort
)

type statusErr struct {
	code uint32
	msg  string
}

func (e *statusErr) Error() string {
	switch e.code {
	case fxNoFile:
		return "nicht gefunden"
	case fxDenied:
		return "keine Berechtigung"
	}
	if e.msg != "" {
		return e.msg
	}
	return fmt.Sprintf("SFTP-Fehler %d", e.code)
}

func (t *sftpTarget) write(body []byte) error {
	b := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	_, err := t.in.Write(append(b, body...))
	return err
}

func (t *sftpTarget) read() (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(t.out, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n < 1 || n > sftpMaxPkt {
		return 0, nil, errors.New("ungültige Antwort des Servers")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(t.out, b); err != nil {
		return 0, nil, err
	}
	return b[0], b[1:], nil
}

// send schickt einen Auftrag; args: string, []byte (mit Länge), uint32, uint64.
func (t *sftpTarget) send(typ byte, args ...any) error {
	t.id++
	b := binary.BigEndian.AppendUint32([]byte{typ}, t.id)
	for _, a := range args {
		switch v := a.(type) {
		case string:
			b = append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
		case []byte:
			b = append(binary.BigEndian.AppendUint32(b, uint32(len(v))), v...)
		case uint32:
			b = binary.BigEndian.AppendUint32(b, v)
		case uint64:
			b = binary.BigEndian.AppendUint64(b, v)
		}
	}
	return t.write(b)
}

// recv liest eine Antwort; ein Status ungleich OK wird zum Fehler.
func (t *sftpTarget) recv() (byte, *reader, error) {
	typ, b, err := t.read()
	if err != nil {
		return 0, nil, err
	}
	r := &reader{b: b}
	r.u32() // Auftragsnummer
	if typ == fxStatus {
		e := &statusErr{code: r.u32()}
		e.msg = r.str()
		if e.code == fxOK {
			return typ, r, nil
		}
		return typ, r, e
	}
	if r.bad {
		return 0, nil, errors.New("ungültige Antwort des Servers")
	}
	return typ, r, nil
}

func (t *sftpTarget) call(typ byte, args ...any) (byte, *reader, error) {
	if err := t.send(typ, args...); err != nil {
		return 0, nil, err
	}
	return t.recv()
}

func (t *sftpTarget) handle(typ byte, args ...any) (string, error) {
	got, r, err := t.call(typ, args...)
	if err != nil {
		return "", err
	}
	if got != fxHandle {
		return "", errors.New("unerwartete Antwort des Servers")
	}
	return r.str(), nil
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.bad, r.b = true, nil
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) u32() uint32 {
	if v := r.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}
func (r *reader) u64() uint64 { return uint64(r.u32())<<32 | uint64(r.u32()) }
func (r *reader) str() string { return string(r.take(int(r.u32()))) }

func (r *reader) attrs() (size int64, mtime int64, dir bool) {
	fl := r.u32()
	if fl&1 != 0 {
		size = int64(r.u64())
	}
	if fl&2 != 0 {
		r.u64()
	}
	if fl&4 != 0 {
		dir = r.u32()&0o170000 == 0o040000
	}
	if fl&8 != 0 {
		r.u32()
		mtime = int64(r.u32())
	}
	if fl&0x80000000 != 0 {
		for n := r.u32(); n > 0 && !r.bad; n-- {
			r.str()
			r.str()
		}
	}
	return
}

// ---------- Dateien ----------

func (t *sftpTarget) stat(p string) (size int64, dir bool, err error) {
	typ, r, err := t.call(fxStat, p)
	if err != nil {
		return 0, false, err
	}
	if typ != fxAttrs {
		return 0, false, errors.New("unerwartete Antwort des Servers")
	}
	size, _, dir = r.attrs()
	return size, dir, nil
}

func (t *sftpTarget) mkdirAll() error {
	if t.dir == "" || t.dir == "." || t.dir == "/" {
		return nil
	}
	cur := ""
	if strings.HasPrefix(t.dir, "/") {
		cur = "/"
	}
	for _, seg := range strings.Split(strings.Trim(t.dir, "/"), "/") {
		if seg == ".." {
			return errors.New("Ordner: ohne „..“")
		}
		cur = path.Join(cur, seg)
		if _, _, err := t.stat(cur); err == nil {
			continue
		}
		if _, _, err := t.call(fxMkdir, cur, uint32(0)); err != nil {
			return fmt.Errorf("Ordner %s anlegen: %w", cur, err)
		}
	}
	return nil
}

func (t *sftpTarget) path(name string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("ungültiger Dateiname %q", name)
	}
	return path.Join(t.dir, name), nil
}

// Put schreibt erst nach „….part“ und benennt dann um – halbe Dateien sehen nie wie Sicherungen aus.
func (t *sftpTarget) Put(_ context.Context, name string, data []byte) error {
	p, err := t.path(name)
	if err != nil {
		return err
	}
	tmp := p + ".part"
	h, err := t.handle(fxOpen, tmp, uint32(0x02|0x08|0x10), uint32(4), uint32(0o600)) // schreiben, anlegen, leeren
	if err != nil {
		return fmt.Errorf("Datei anlegen: %w", err)
	}
	fail := func(err error) error {
		_, _, _ = t.call(fxClose, h)
		_, _, _ = t.call(fxRemove, tmp)
		return fmt.Errorf("Hochladen: %w", err)
	}
	open := 0
	var werr error
	for off := 0; off < len(data) && werr == nil; off += sftpChunk {
		if err := t.send(fxWrite, h, uint64(off), data[off:min(off+sftpChunk, len(data))]); err != nil {
			return err
		}
		if open++; open == sftpWindow {
			_, _, werr = t.recv()
			open--
		}
	}
	for ; open > 0; open-- {
		if _, _, err := t.recv(); err != nil && werr == nil {
			werr = err
		}
	}
	if werr != nil {
		return fail(werr)
	}
	if _, _, err := t.call(fxClose, h); err != nil {
		return fmt.Errorf("Hochladen: %w", err)
	}
	if n, _, err := t.stat(tmp); err != nil || n != int64(len(data)) {
		_, _, _ = t.call(fxRemove, tmp)
		return fmt.Errorf("unvollständig hochgeladen (%d von %d Byte)", n, len(data))
	}
	if _, _, err := t.call(fxRename, tmp, p); err != nil {
		_, _, _ = t.call(fxRemove, tmp)
		return fmt.Errorf("Umbenennen: %w", err)
	}
	return nil
}

func (t *sftpTarget) List(context.Context) ([]File, error) {
	d := t.dir
	if d == "" {
		d = "."
	}
	h, err := t.handle(fxOpendir, d)
	if err != nil {
		return nil, fmt.Errorf("Ordner lesen: %w", err)
	}
	var out []File
	for {
		typ, r, err := t.call(fxReaddir, h)
		var se *statusErr
		if errors.As(err, &se) && se.code == fxEOF {
			break
		}
		if err == nil && typ != fxNam {
			err = errors.New("unerwartete Antwort des Servers")
		}
		if err != nil {
			_, _, _ = t.call(fxClose, h)
			return nil, fmt.Errorf("Ordner lesen: %w", err)
		}
		for n := r.u32(); n > 0 && !r.bad; n-- {
			f := File{Name: r.str()}
			r.str() // „ls -l“-Zeile
			var dir bool
			f.Size, f.Time, dir = r.attrs()
			if !dir && !r.bad {
				out = append(out, f)
			}
		}
	}
	_, _, err = t.call(fxClose, h)
	return keepValid(out), err
}

func (t *sftpTarget) Get(_ context.Context, name string) ([]byte, error) {
	p, err := t.path(name)
	if err != nil {
		return nil, err
	}
	h, err := t.handle(fxOpen, p, uint32(0x01), uint32(0))
	if err != nil {
		return nil, fmt.Errorf("Herunterladen: %w", err)
	}
	defer t.call(fxClose, h)
	var b []byte
	for {
		typ, r, err := t.call(fxRead, h, uint64(len(b)), uint32(sftpChunk))
		var se *statusErr
		if errors.As(err, &se) && se.code == fxEOF {
			return b, nil
		}
		if err != nil {
			return nil, fmt.Errorf("Herunterladen: %w", err)
		}
		d := r.str()
		if typ != fxData || d == "" {
			return nil, errors.New("unerwartete Antwort des Servers")
		}
		if b = append(b, d...); len(b) > maxDownload {
			return nil, errors.New("Datei zu groß")
		}
	}
}

func (t *sftpTarget) Delete(_ context.Context, name string) error {
	p, err := t.path(name)
	if err != nil {
		return err
	}
	_, _, err = t.call(fxRemove, p)
	return err
}

func (t *sftpTarget) Close() error {
	t.stop()
	if t.cl != nil {
		_ = t.cl.Close()
	}
	return t.conn.Close()
}
