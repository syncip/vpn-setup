package dpi

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/bpf"
)

func ipPkt(proto byte, v6 bool, sport, dport uint16, seq uint32, flags byte, data []byte) []byte {
	var l4 []byte
	if proto == TCP {
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint32(l4[4:], seq)
		l4[12], l4[13] = 5<<4, flags
	} else {
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[4:], uint16(8+len(data)))
	}
	binary.BigEndian.PutUint16(l4, sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	l4 = append(l4, data...)
	if v6 {
		h := make([]byte, 40)
		h[0], h[6] = 0x60, proto
		binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
		copy(h[8:], netip.MustParseAddr("fd42:42:42::2").AsSlice())
		copy(h[24:], netip.MustParseAddr("2001:db8::1").AsSlice())
		return append(h, l4...)
	}
	h := make([]byte, 20)
	h[0], h[9] = 0x45, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(l4)))
	copy(h[12:], []byte{10, 8, 0, 2})
	copy(h[16:], []byte{93, 184, 216, 34})
	return append(h, l4...)
}

// clientHello: echtes ClientHello von crypto/tls (mit Post-Quanten-Schlüssel, also > 1200 Byte).
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name}).Handshake() }()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8192)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	for n < 5+int(binary.BigEndian.Uint16(buf[3:])) {
		m, err := b.Read(buf[n:])
		if err != nil {
			t.Fatal(err)
		}
		n += m
	}
	return buf[:n]
}

func vm(t *testing.T) *bpf.VM {
	t.Helper()
	f, err := Filter()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bpf.Assemble(f); err != nil {
		t.Fatal(err)
	}
	v, err := bpf.NewVM(f)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func takes(t *testing.T, v *bpf.VM, p []byte) bool {
	t.Helper()
	n, err := v.Run(p)
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestTLSSplit(t *testing.T) {
	ch := clientHello(t, "www.Example.org")
	v := vm(t)
	for _, v6 := range []bool{false, true} {
		for _, cut := range []int{len(ch), 60, 700, len(ch) - 1} {
			s := NewSniffer()
			p1 := ipPkt(TCP, v6, 5000, 443, 100, 0x10, ch[:cut])
			if !takes(t, v, p1) {
				t.Fatal("Filter verwirft das ClientHello")
			}
			_, h, ok := s.Feed(p1, time.Now())
			if !ok && cut < len(ch) {
				p2 := ipPkt(TCP, v6, 5000, 443, 100+uint32(cut), 0x18, ch[cut:])
				if !takes(t, v, p2) {
					t.Fatal("Filter verwirft den zweiten Teil")
				}
				_, h, ok = s.Feed(p2, time.Now())
			}
			if !ok || h.Host != "www.example.org" || h.Proto != "tls" {
				t.Errorf("v6=%v cut=%d: %v %+v", v6, cut, ok, h)
			}
			if len(s.part) != 0 {
				t.Errorf("Rest im Speicher: %d", len(s.part))
			}
		}
	}
}

func TestFilterDrops(t *testing.T) {
	v := vm(t)
	data := append([]byte{0x17, 3, 3, 5, 0}, make([]byte, 1000)...)
	for n, p := range map[string][]byte{
		"ACK ohne Daten":          ipPkt(TCP, false, 5000, 443, 1, 0x10, nil),
		"TLS-Daten":               ipPkt(TCP, false, 5000, 443, 1, 0x18, data),
		"Mitte eines Datenstroms": ipPkt(TCP, false, 5000, 443, 1, 0x10, make([]byte, 1300)),
		"Download":                ipPkt(TCP, true, 443, 5000, 1, 0x18, make([]byte, 1300)),
		"QUIC kurzer Kopf":        ipPkt(UDP, false, 5000, 443, 0, 0, append([]byte{0x45}, make([]byte, 1200)...)),
		"QUIC-Handshake":          ipPkt(UDP, false, 5000, 443, 0, 0, append([]byte{0xe0, 0, 0, 0, 1}, make([]byte, 100)...)),
		"DNS":                     ipPkt(UDP, false, 5000, 53, 0, 0, make([]byte, 40)),
		"leer":                    {},
	} {
		if n == "QUIC-Handshake" {
			if p[28]&0xf0 != 0xe0 {
				t.Fatal("Testpaket")
			}
		}
		if takes(t, v, p) {
			t.Errorf("%s: kommt durch", n)
		}
	}
	stun := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)
	wg := append([]byte{1, 0, 0, 0}, make([]byte, 144)...)
	for n, p := range map[string][]byte{
		"http": ipPkt(TCP, false, 5000, 8080, 1, 0x18, []byte("GET /geheim?x=1 HTTP/1.1\r\nHost: Example.com:8080\r\n\r\n")),
		"ssh":  ipPkt(TCP, true, 5000, 22, 1, 0x18, []byte("SSH-2.0-x\r\n")),
		"stun": ipPkt(UDP, false, 5000, 3478, 0, 0, stun), "wireguard": ipPkt(UDP, true, 5000, 9999, 0, 0, wg),
		"bittorrent": ipPkt(TCP, false, 5000, 6881, 1, 0x18, append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...)),
	} {
		if !takes(t, v, p) {
			t.Errorf("%s: verworfen", n)
		}
		_, h, ok := NewSniffer().Feed(p, time.Now())
		if !ok || h.Proto != n {
			t.Errorf("%s: %v %+v", n, ok, h)
		}
		if n == "http" && h.Host != "example.com" {
			t.Errorf("Host %q", h.Host)
		}
	}
}

func TestQUICKeys(t *testing.T) { // RFC 9001, Anhang A.1
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k, err := clientKeys(quicV1, dcid)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.iv) != "fa044b2f42a3fd3b46fb255c" {
		t.Errorf("iv %x", k.iv)
	}
	sample, _ := hex.DecodeString("d1b1c98dd7689fb8ec11d242b123dc9b") // A.2
	var m [16]byte
	k.hp.Encrypt(m[:], sample)
	if hex.EncodeToString(m[:5]) != "437b9aec36" {
		t.Errorf("Maske %x", m[:5])
	}
}

// quicInitial verschlüsselt CRYPTO-Stücke zu einem Initial-Paket.
func quicInitial(t *testing.T, ver uint32, dcid []byte, num byte, frames []byte) []byte {
	t.Helper()
	k, err := clientKeys(ver, dcid)
	if err != nil {
		t.Fatal(err)
	}
	for len(frames) < 1100 {
		frames = append(frames, 0)
	}
	first := byte(0xc0)
	if ver == quicV2 {
		first = 0xd0
	}
	h := binary.BigEndian.AppendUint32([]byte{first}, ver)
	h = append(h, byte(len(dcid)))
	h = append(h, dcid...)
	h = append(h, 0, 0) // keine Quell-ID, kein Token
	h = binary.BigEndian.AppendUint16(h, 0x4000|uint16(1+len(frames)+16))
	pn := len(h)
	h = append(h, num)
	nonce := append([]byte(nil), k.iv...)
	nonce[11] ^= num
	pkt := k.aead.Seal(append([]byte(nil), h...), nonce, frames, h)
	var m [16]byte
	k.hp.Encrypt(m[:], pkt[pn+4:pn+20])
	pkt[0] ^= m[0] & 0x0f
	pkt[pn] ^= m[1]
	return pkt
}

func crypt(off int, b []byte) []byte {
	f := []byte{6}
	f = binary.BigEndian.AppendUint16(f, 0x4000|uint16(off))
	f = binary.BigEndian.AppendUint16(f, 0x4000|uint16(len(b)))
	return append(f, b...)
}

func TestQUIC(t *testing.T) {
	hs := clientHello(t, "video.example.net")[5:]
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	v := vm(t)
	for _, ver := range []uint32{quicV1, quicV2} {
		s := NewSniffer()
		half := len(hs) / 2
		// durcheinander: zuerst das Ende, dann (mit PING und ACK davor) der Anfang
		p1 := quicInitial(t, ver, dcid, 0, crypt(half, hs[half:]))
		p2 := quicInitial(t, ver, dcid, 1, append([]byte{1, 2, 0, 0, 0, 0}, crypt(0, hs[:half])...))
		var h Hit
		ok := false
		for i, p := range [][]byte{p1, p2} {
			ip := ipPkt(UDP, false, 5000, 443, 0, 0, p)
			if !takes(t, v, ip) {
				t.Fatalf("Version %x: Filter verwirft Initial", ver)
			}
			if _, h, ok = s.Feed(ip, time.Now()); ok && i == 0 {
				t.Fatal("zu früh erkannt")
			}
		}
		if !ok || h.Host != "video.example.net" || h.Proto != "quic" {
			t.Errorf("Version %x: %v %+v", ver, ok, h)
		}
	}
}

func FuzzFeed(f *testing.F) {
	f.Add(ipPkt(UDP, false, 1, 443, 0, 0, append([]byte{0xc0, 0, 0, 0, 1, 8}, make([]byte, 60)...)))
	f.Add(ipPkt(TCP, true, 1, 443, 0, 0x18, []byte{0x16, 3, 1, 0, 9, 1, 0, 0, 90, 3, 3}))
	s := NewSniffer()
	f.Fuzz(func(t *testing.T, b []byte) {
		s.Feed(b, time.Now())
		if len(b) > 50 { // auch hinter die Entschlüsselung schauen
			(&quicState{}).frames(b)
			parseHello(b)
			recordHello(b)
		}
	})
}

func TestConntrack(t *testing.T) {
	out := `tcp      6 431999 ESTABLISHED src=10.8.0.2 dst=93.184.216.34 sport=5000 dport=443 packets=12 bytes=1500 src=93.184.216.34 dst=10.10.10.3 sport=443 dport=61000 packets=20 bytes=25000 [ASSURED] mark=1090519040 use=1
udp      17 29 src=fd42:42:42::2 dst=2001:db8::1 sport=5353 dport=443 packets=1 bytes=76 [UNREPLIED] src=2001:db8::1 dst=fd42:42:42::2 sport=443 dport=5353 packets=0 bytes=0 mark=0 use=1
icmp     1 29 src=10.8.0.2 dst=1.1.1.1 type=8 code=0 id=1 packets=1 bytes=84 src=1.1.1.1 dst=10.10.10.3 type=0 code=0 id=1 packets=1 bytes=84 mark=0 use=1
udp      17 29 src=10.8.0.3 dst=1.1.1.1 sport=1 dport=53 src=1.1.1.1 dst=10.10.10.3 sport=53 dport=2 mark=0 use=1
kaputt src= dst=
`
	f := ParseConntrack(out)
	if len(f) != 3 {
		t.Fatalf("%d Verbindungen", len(f))
	}
	if a := f[0]; a.Up != 1500 || a.Down != 25000 || a.Mark>>24 != 65 || !a.Acct || a.Nat.Src.String() != "10.10.10.3:61000" || a.Nat.Dst != a.Key.Dst {
		t.Errorf("%+v", a)
	}
	if f[1].Key.Proto != UDP || f[1].Up != 76 || f[2].Acct {
		t.Errorf("%+v %+v", f[1], f[2])
	}
}

func TestClassify(t *testing.T) {
	k := func(p uint8, dst string) Key {
		return Key{p, netip.MustParseAddrPort("10.8.0.2:5000"), netip.MustParseAddrPort(dst)}
	}
	for _, c := range []struct{ dst, host, hit, app, proto string }{
		{"1.2.3.4:443", "rr3---sn-4g5e.googlevideo.com", "quic", "youtube", "quic"},
		{"1.2.3.4:443", "mail.google.com", "tls", "gmail", "tls"},
		{"1.2.3.4:443", "notgoogle.com", "tls", "web", "tls"},
		{"149.154.167.50:443", "", "", "telegram", "tls"},
		{"1.2.3.4:443", "", "", "", "tls"},
		{"1.2.3.4:51413", "", "bittorrent", "bittorrent", "bittorrent"},
		{"1.2.3.4:22", "", "", "ssh", "ssh"},
	} {
		if app, pr := Classify(k(TCP, c.dst), c.host, c.hit); app != c.app || pr != c.proto {
			t.Errorf("%+v: %s %s", c, app, pr)
		}
	}
	for h, want := range map[string]string{"rr3---sn-4g5e.googlevideo.com": "googlevideo.com", "mail.google.com": "mail.google.com",
		"www.bbc.co.uk": "bbc.co.uk", "a.b.example.org": "b.example.org", "example.org": "example.org"} {
		if got := Site(h); got != want {
			t.Errorf("Site(%s) = %s", h, got)
		}
	}
	cats := map[string]bool{}
	for _, c := range Cats {
		cats[c[0]] = true
	}
	seen := map[string]string{}
	for _, d := range defs {
		if !cats[d.cat] {
			t.Errorf("%s: Kategorie %s", d.id, d.cat)
		}
		for _, h := range bytes.Fields([]byte(d.domains)) {
			if o := seen[string(h)]; o != "" {
				t.Errorf("%s doppelt: %s und %s", h, o, d.id)
			}
			seen[string(h)] = d.id
		}
	}
}
