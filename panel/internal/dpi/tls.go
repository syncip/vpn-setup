package dpi

import "encoding/binary"

// recordHello: ClientHello aus TLS-Records (auch über mehrere Records verteilt).
func recordHello(b []byte) (host string, done bool) {
	var hs []byte
	for len(b) >= 5 {
		if b[0] != 0x16 {
			return "", true
		}
		n := int(binary.BigEndian.Uint16(b[3:]))
		if n == 0 {
			return "", true
		}
		hs = append(hs, b[5:min(5+n, len(b))]...)
		if len(b) < 5+n {
			break
		}
		b = b[5+n:]
	}
	return parseHello(hs)
}

// parseHello sucht den Servernamen in einem (vielleicht noch unvollständigen) ClientHello.
// done=false: es fehlen noch Daten. done=true und host="": kein (lesbarer) Name.
func parseHello(b []byte) (host string, done bool) {
	if len(b) < 4 {
		return "", false
	}
	if b[0] != 1 {
		return "", true
	}
	total := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if total > 64<<10 {
		return "", true
	}
	b = b[4:]
	complete := len(b) >= total
	if complete {
		b = b[:total]
	}
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		b = b[n:]
		return true
	}
	if !skip(34) || len(b) < 1 || !skip(1+int(b[0])) || // Version, Zufall, Sitzung
		len(b) < 2 || !skip(2+int(binary.BigEndian.Uint16(b))) || // Verfahren
		len(b) < 1 || !skip(1+int(b[0])) || !skip(2) { // Kompression, Länge der Erweiterungen
		return "", complete
	}
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return "", complete
		}
		if typ == 0 {
			e := b[4 : 4+n]
			if len(e) < 5 || e[2] != 0 {
				return "", true
			}
			l := int(binary.BigEndian.Uint16(e[3:]))
			if len(e) < 5+l {
				return "", true
			}
			return CleanHost(string(e[5 : 5+l])), true
		}
		b = b[4+n:]
	}
	return "", complete
}
