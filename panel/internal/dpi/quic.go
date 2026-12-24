package dpi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

// QUIC-Initial (RFC 9001 §5, Version 2: RFC 9369): Der Schlüssel folgt allein aus der Verbindungs-ID im
// Paket – jeder Beobachter kann das ClientHello lesen, der übrige Verkehr bleibt verschlüsselt.

const (
	quicV1 = 1
	quicV2 = 0x6b3343cf
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

type quicKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func expandLabel(secret []byte, label string, n int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(6+len(label)))
	info = append(info, "tls13 "+label...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		return make([]byte, n)
	}
	return out
}

func clientKeys(version uint32, dcid []byte) (*quicKeys, error) {
	salt, pre := saltV1, "quic "
	if version == quicV2 {
		salt, pre = saltV2, "quicv2 "
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, err
	}
	secret := expandLabel(initial, "client in", 32)
	blk, err := aes.NewCipher(expandLabel(secret, pre+"key", 16))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(expandLabel(secret, pre+"hp", 16))
	if err != nil {
		return nil, err
	}
	return &quicKeys{aead, expandLabel(secret, pre+"iv", 12), hp}, nil
}

type quicFrag struct {
	off  int
	data []byte
}

// quicState sammelt die CRYPTO-Stücke des ClientHello (Browser verteilen es absichtlich durcheinander
// auf mehrere Pakete).
type quicState struct {
	keys  *quicKeys
	frags []quicFrag
	size  int
}

func varint(b []byte) (v uint64, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}

// feed liest alle Initial-Pakete eines Datagramms; true = neue Stücke dazugekommen.
func (q *quicState) feed(d []byte) bool {
	got := false
	for len(d) > 7 && d[0]&0xc0 == 0xc0 {
		ver := binary.BigEndian.Uint32(d[1:])
		want := byte(0)
		if ver == quicV2 {
			want = 1
		} else if ver != quicV1 {
			break
		}
		typ := d[0] >> 4 & 3
		p := 5
		dl := int(d[p])
		if dl > 20 || len(d) < p+1+dl+1 {
			break
		}
		dcid := d[p+1 : p+1+dl]
		p += 1 + dl
		sl := int(d[p])
		p += 1 + sl
		if sl > 20 || len(d) < p {
			break
		}
		if typ == want { // nur Initial hat ein Token
			tl, n := varint(d[p:])
			if n == 0 || tl > uint64(len(d)-p-n) {
				break
			}
			p += n + int(tl)
		}
		l, n := varint(d[p:])
		if n == 0 || l > uint64(len(d)-p-n) || l < 20 {
			break
		}
		p += n
		end := p + int(l)
		if typ == want && q.open(d[:end], p, ver, dcid) {
			got = true
		}
		d = d[end:]
	}
	return got
}

func (q *quicState) open(pkt []byte, pn int, ver uint32, dcid []byte) bool {
	if len(pkt) < pn+20 {
		return false
	}
	try := func(k *quicKeys) []byte {
		var mask [16]byte
		k.hp.Encrypt(mask[:], pkt[pn+4:pn+20])
		first := pkt[0] ^ mask[0]&0x0f
		pl := int(first&3) + 1
		hdr := append([]byte(nil), pkt[:pn+pl]...)
		hdr[0] = first
		num := uint64(0)
		for i := 0; i < pl; i++ {
			hdr[pn+i] ^= mask[1+i]
			num = num<<8 | uint64(hdr[pn+i])
		}
		nonce := append([]byte(nil), k.iv...)
		for i := 0; i < 8; i++ {
			nonce[11-i] ^= byte(num >> (8 * i))
		}
		out, err := k.aead.Open(nil, nonce, pkt[pn+pl:], hdr)
		if err != nil {
			return nil
		}
		return out
	}
	var plain []byte
	if q.keys != nil { // Schlüssel des ersten Pakets gilt weiter, auch wenn sich die ID ändert
		plain = try(q.keys)
	}
	if plain == nil {
		k, err := clientKeys(ver, dcid)
		if err != nil {
			return false
		}
		if plain = try(k); plain == nil {
			return false // z. B. Antwort des Servers
		}
		q.keys = k
	}
	return q.frames(plain)
}

func (q *quicState) frames(b []byte) bool {
	got := false
	next := func() (int, bool) {
		v, n := varint(b)
		if n == 0 || v > 1<<20 {
			return 0, false
		}
		b = b[n:]
		return int(v), true
	}
	// Bestätigungsnummern/Verzögerungen dürfen beliebig groß sein
	skip := func() bool {
		_, n := varint(b)
		b = b[n:]
		return n > 0
	}
	for len(b) > 0 {
		t := b[0]
		b = b[1:]
		switch t {
		case 0, 1: // Füllbytes, PING
		case 2, 3: // ACK
			if !skip() || !skip() {
				return got
			}
			cnt, ok := next()
			if !ok || !skip() {
				return got
			}
			if t == 3 {
				cnt = cnt*2 + 3
			} else {
				cnt *= 2
			}
			for i := 0; i < cnt; i++ {
				if !skip() {
					return got
				}
			}
		case 6: // CRYPTO
			off, ok1 := next()
			n, ok2 := next()
			if !ok1 || !ok2 || n > len(b) || off+n > partSize || len(q.frags) > 256 || q.size+n > 2*partSize {
				return got
			}
			q.frags = append(q.frags, quicFrag{off, append([]byte(nil), b[:n]...)})
			q.size += n
			b = b[n:]
			got = true
		default:
			return got
		}
	}
	return got
}

// data: zusammenhängender Anfang des ClientHello.
func (q *quicState) data() []byte {
	sort.SliceStable(q.frags, func(i, j int) bool { return q.frags[i].off < q.frags[j].off })
	var out []byte
	for _, f := range q.frags {
		if f.off > len(out) {
			break
		}
		if end := f.off + len(f.data); end > len(out) {
			out = append(out, f.data[len(out)-f.off:]...)
		}
	}
	return out
}
