package dpi

import (
	"net/netip"
	"strconv"
	"strings"
)

// Flow: eine Verbindung laut conntrack. Up/Down sind Summen seit ihrem Beginn (Byte inkl. IP-Kopf).
type Flow struct {
	Key      Key
	Nat      Key // wie die Verbindung nach der NAT aussieht (Quelle = Adresse des Servers bzw. Ausgangs)
	Up, Down int64
	Mark     uint32
	Acct     bool // Zähler vorhanden (nf_conntrack_acct)
}

// ParseConntrack liest „conntrack -L“ (IPv4 und IPv6); nur TCP und UDP.
func ParseConntrack(out string) []Flow {
	var res []Flow
	for len(out) > 0 {
		line, rest, _ := strings.Cut(out, "\n")
		out = rest
		var f Flow
		switch {
		case strings.HasPrefix(line, "tcp "):
			f.Key.Proto = TCP
		case strings.HasPrefix(line, "udp "):
			f.Key.Proto = UDP
		default:
			continue
		}
		var a [2][2]netip.Addr // [Richtung][Quelle, Ziel]
		var p [2][2]uint16
		var by [2]int64
		dir := -1
		for w := range strings.FieldsSeq(line) {
			k, v, ok := strings.Cut(w, "=")
			if !ok {
				continue
			}
			if k == "src" {
				dir++
			}
			if k == "mark" {
				n, _ := strconv.ParseUint(v, 10, 32)
				f.Mark = uint32(n)
				continue
			}
			if dir < 0 || dir > 1 {
				continue
			}
			switch k {
			case "src":
				a[dir][0], _ = netip.ParseAddr(v)
			case "dst":
				a[dir][1], _ = netip.ParseAddr(v)
			case "sport", "dport":
				n, _ := strconv.ParseUint(v, 10, 16)
				i := 0
				if k == "dport" {
					i = 1
				}
				p[dir][i] = uint16(n)
			case "bytes":
				by[dir], _ = strconv.ParseInt(v, 10, 64)
				f.Acct = true
			}
		}
		if dir != 1 || !a[0][0].IsValid() || !a[0][1].IsValid() || !a[1][0].IsValid() || !a[1][1].IsValid() {
			continue
		}
		f.Key.Src, f.Key.Dst = netip.AddrPortFrom(a[0][0], p[0][0]), netip.AddrPortFrom(a[0][1], p[0][1])
		f.Nat = Key{f.Key.Proto, netip.AddrPortFrom(a[1][1], p[1][1]), netip.AddrPortFrom(a[1][0], p[1][0])}
		f.Up, f.Down = by[0], by[1]
		res = append(res, f)
	}
	return res
}
