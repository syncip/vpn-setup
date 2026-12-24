// Package dpi erkennt, wohin Verbindungen gehen und welche Anwendung dahintersteckt.
//
// Angesehen wird nur der Anfang einer Verbindung: der unverschlüsselte Servername im TLS-ClientHello
// (SNI) bzw. im ersten QUIC-Paket, der Host einer HTTP-Anfrage und eindeutige Kennungen (SSH, BitTorrent,
// STUN, WireGuard). Nichts wird entschlüsselt außer dem QUIC-Initial, dessen Schlüssel im Paket selbst
// steht (RFC 9001); Inhalte, Adresszeilen oder Seiten werden weder ausgewertet noch gespeichert.
//
//   - packet.go   IP/TCP/UDP lesen, Sniffer (setzt über mehrere Pakete verteilte ClientHellos zusammen)
//   - tls.go      ClientHello · quic.go QUIC-Initial
//   - filter.go   Kernel-Filter (cBPF): nur Verbindungsanfänge kommen überhaupt im Panel an
//   - capture_*.go Mitschnitt (AF_PACKET) · conntrack.go Mengen je Verbindung · apps.go Anwendungen
package dpi

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

const (
	TCP = 6
	UDP = 17
)

// Key: Verbindung in Richtung vom Gerät zum Ziel.
type Key struct {
	Proto    uint8
	Src, Dst netip.AddrPort
}

// Packet: ein gelesenes IP-Paket.
type Packet struct {
	Key  Key
	Seq  uint32 // nur TCP
	Data []byte
}

// Parse liest ein IP-Paket (ohne Ethernet-Kopf).
func Parse(b []byte) (Packet, bool) {
	var p Packet
	if len(b) < 20 {
		return p, false
	}
	var src, dst netip.Addr
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		hl, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
		if hl < 20 || len(b) < hl || binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			return p, false
		}
		if total >= hl && total < len(b) { // Füllbytes; 0 bzw. größer bei zusammengefassten Paketen (GRO)
			b = b[:total]
		}
		p.Key.Proto = b[9]
		src, dst, l4 = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[hl:]
	case 6:
		if len(b) < 40 {
			return p, false
		}
		if n := int(binary.BigEndian.Uint16(b[4:])); n > 0 && 40+n < len(b) {
			b = b[:40+n]
		}
		p.Key.Proto = b[6]
		src, dst, l4 = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), b[40:]
	default:
		return p, false
	}
	switch p.Key.Proto {
	case TCP:
		if len(l4) < 20 {
			return p, false
		}
		off := int(l4[12]>>4) * 4
		if off < 20 || off > len(l4) {
			return p, false
		}
		p.Seq = binary.BigEndian.Uint32(l4[4:])
		p.Data = l4[off:]
	case UDP:
		if len(l4) < 8 {
			return p, false
		}
		p.Data = l4[8:]
	default:
		return p, false
	}
	p.Key.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4))
	p.Key.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:]))
	return p, true
}

// Hit: was am Anfang einer Verbindung zu erkennen war.
type Hit struct {
	Proto string // tls | quic | http | ssh | bittorrent | stun | wireguard
	Host  string // Servername ("" = keiner)
}

const (
	partMax  = 4096 // gleichzeitig unvollständige Anfänge
	partSize = 32 << 10
	partKeep = 10 * time.Second
)

type partial struct {
	at   time.Time
	buf  []byte // TCP: fortlaufende Daten
	next uint32
	quic *quicState
}

// Sniffer wertet Pakete aus; nicht für mehrere Goroutinen gleichzeitig.
type Sniffer struct {
	part map[Key]*partial
}

func NewSniffer() *Sniffer { return &Sniffer{part: map[Key]*partial{}} }

func (s *Sniffer) keep(k Key, p *partial) {
	if len(s.part) >= partMax {
		for o, q := range s.part {
			if p.at.Sub(q.at) > partKeep {
				delete(s.part, o)
			}
		}
		if len(s.part) >= partMax { // Flut: von vorn
			clear(s.part)
		}
	}
	s.part[k] = p
}

// Feed verarbeitet ein IP-Paket; ok = etwas erkannt (je Verbindung in der Regel einmal).
func (s *Sniffer) Feed(ip []byte, now time.Time) (Key, Hit, bool) {
	p, ok := Parse(ip)
	if !ok || len(p.Data) == 0 {
		return Key{}, Hit{}, false
	}
	var h Hit
	if p.Key.Proto == TCP {
		h, ok = s.tcp(p, now)
	} else {
		h, ok = s.udp(p, now)
	}
	return p.Key, h, ok
}

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("OPTIONS "), []byte("CONNECT ")}

func (s *Sniffer) tcp(p Packet, now time.Time) (Hit, bool) {
	d := p.Data
	if q := s.part[p.Key]; q != nil && q.buf != nil {
		if now.Sub(q.at) > partKeep || len(q.buf)+len(d) > partSize {
			delete(s.part, p.Key)
		} else if p.Seq == q.next {
			q.buf = append(q.buf, d...)
			q.next += uint32(len(d))
			return s.hello(p.Key, q)
		} else {
			return Hit{}, false // doppelt oder außer der Reihe
		}
	}
	if len(d) > 5 && d[0] == 0x16 && d[1] == 3 && d[5] == 1 {
		return s.hello(p.Key, &partial{at: now, buf: bytes.Clone(d[:min(len(d), partSize)]), next: p.Seq + uint32(len(d))})
	}
	for _, m := range httpMethods {
		if bytes.HasPrefix(d, m) {
			return Hit{"http", httpHost(d)}, true
		}
	}
	if bytes.HasPrefix(d, []byte("SSH-")) {
		return Hit{Proto: "ssh"}, true
	}
	if bytes.HasPrefix(d, []byte("\x13BitTorrent protocol")) {
		return Hit{Proto: "bittorrent"}, true
	}
	return Hit{}, false
}

func (s *Sniffer) hello(k Key, q *partial) (Hit, bool) {
	host, done := recordHello(q.buf)
	if !done {
		s.keep(k, q)
		return Hit{}, false
	}
	delete(s.part, k)
	return Hit{"tls", host}, true
}

func (s *Sniffer) udp(p Packet, now time.Time) (Hit, bool) {
	d := p.Data
	switch {
	case len(d) >= 20 && d[0] < 4 && binary.BigEndian.Uint32(d[4:]) == 0x2112A442:
		return Hit{Proto: "stun"}, true
	case len(d) == 148 && bytes.Equal(d[:4], []byte{1, 0, 0, 0}):
		return Hit{Proto: "wireguard"}, true
	case len(d) > 12 && (bytes.HasPrefix(d, []byte("d1:ad2:id")) || bytes.HasPrefix(d, []byte("d1:rd2:id"))):
		return Hit{Proto: "bittorrent"}, true
	case len(d) > 20 && d[0]&0xc0 == 0xc0:
		q := s.part[p.Key]
		if q == nil || q.quic == nil || now.Sub(q.at) > partKeep {
			q = &partial{at: now, quic: &quicState{}}
		}
		if !q.quic.feed(d) {
			return Hit{}, false
		}
		host, done := parseHello(q.quic.data())
		if !done {
			s.keep(p.Key, q)
			return Hit{}, false
		}
		delete(s.part, p.Key)
		return Hit{"quic", host}, true
	}
	return Hit{}, false
}

// httpHost: Host einer HTTP-Anfrage (nur der Name, keine Adresszeile).
func httpHost(d []byte) string {
	if len(d) > 8192 {
		d = d[:8192]
	}
	for i, line := range bytes.Split(d, []byte("\r\n")) {
		if i == 0 {
			continue
		}
		if len(line) == 0 {
			break
		}
		if k, v, ok := bytes.Cut(line, []byte(":")); ok && strings.EqualFold(string(k), "host") {
			h := strings.TrimSpace(string(v))
			if ap, err := netip.ParseAddrPort(h); err == nil {
				h = ap.Addr().String()
			} else if j := strings.LastIndexByte(h, ':'); j > 0 && strings.Count(h, ":") == 1 {
				h = h[:j]
			}
			return CleanHost(h)
		}
	}
	return ""
}

// CleanHost: kleingeschriebener Name, "" wenn er keiner sein kann (kommt von fremden Geräten!).
func CleanHost(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "" // Adresse statt Name
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return h
}
