package dpi

import (
	"fmt"

	"golang.org/x/net/bpf"
)

// Kernel-Filter: Nur Pakete, mit denen eine Verbindung beginnt, werden dem Panel überhaupt übergeben –
// Videos, Downloads usw. verwirft der Kernel, bevor etwas kopiert wird. Durch kommen:
//   TCP  TLS-ClientHello, HTTP-Anfrage, SSH, BitTorrent; dazu Port 443 mit PSH-Bit, das kein TLS-Datensatz
//        ist (zweiter Teil eines großen ClientHello – mit Post-Quanten-Schlüsseln der Normalfall)
//   UDP  QUIC-Initial, STUN, WireGuard-Handshake, BitTorrent-DHT

const snapLen = 0x40000

type asm struct {
	ins  []bpf.Instruction
	jump map[int][2]string // Befehl → Ziele (wahr, falsch); "" = weiter
	lbl  map[string]int
}

func (a *asm) add(i ...bpf.Instruction) { a.ins = append(a.ins, i...) }
func (a *asm) label(n string)           { a.lbl[n] = len(a.ins) }
func (a *asm) jeq(v uint32, t, f string) {
	a.jump[len(a.ins)] = [2]string{t, f}
	a.add(bpf.JumpIf{Cond: bpf.JumpEqual, Val: v})
}

func (a *asm) build() ([]bpf.Instruction, error) {
	for i, j := range a.jump {
		var d [2]int
		for k, n := range j {
			if n == "" {
				continue
			}
			to, ok := a.lbl[n]
			if d[k] = to - i - 1; !ok || d[k] < 0 || d[k] > 255 {
				return nil, fmt.Errorf("Filter: Sprung nach %q", n)
			}
		}
		in := a.ins[i].(bpf.JumpIf)
		in.SkipTrue, in.SkipFalse = uint8(d[0]), uint8(d[1])
		a.ins[i] = in
	}
	return a.ins, nil
}

// Filter für Pakete, die mit dem IP-Kopf beginnen (AF_PACKET, SOCK_DGRAM).
func Filter() ([]bpf.Instruction, error) {
	a := &asm{jump: map[int][2]string{}, lbl: map[string]int{}}
	and := func(v uint32) bpf.Instruction { return bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: v} }
	a.add(bpf.LoadAbsolute{Off: 0, Size: 1}, and(0xf0))
	a.jeq(0x40, "", "v6")
	a.add(bpf.LoadAbsolute{Off: 6, Size: 2}, and(0x1fff))
	a.jeq(0, "", "drop1") // Folgestück eines zerlegten Pakets
	a.add(bpf.LoadMemShift{Off: 0}, bpf.LoadAbsolute{Off: 9, Size: 1})
	a.jeq(TCP, "tcp", "")
	a.jeq(UDP, "udp", "drop1")
	a.label("v6")
	a.jeq(0x60, "", "drop1")
	a.add(bpf.LoadConstant{Dst: bpf.RegX, Val: 40}, bpf.LoadAbsolute{Off: 6, Size: 1})
	a.jeq(TCP, "tcp", "")
	a.jeq(UDP, "udp", "drop1")
	a.label("drop1")
	a.add(bpf.RetConstant{Val: 0})

	// X = Anfang des TCP-Kopfs. Speicher 0: 1 = Port 443 mit PSH
	a.label("tcp")
	a.add(bpf.LoadConstant{Dst: bpf.RegA, Val: 0}, bpf.StoreScratch{Src: bpf.RegA, N: 0})
	a.add(bpf.LoadIndirect{Off: 13, Size: 1}, and(8))
	a.jeq(0, "payload", "")
	a.add(bpf.LoadIndirect{Off: 2, Size: 2})
	a.jeq(443, "", "payload")
	a.add(bpf.LoadConstant{Dst: bpf.RegA, Val: 1}, bpf.StoreScratch{Src: bpf.RegA, N: 0})
	a.label("payload")
	a.add(bpf.LoadIndirect{Off: 12, Size: 1}, and(0xf0), bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 2}, bpf.ALUOpX{Op: bpf.ALUOpAdd}, bpf.TAX{})
	a.add(bpf.LoadIndirect{Off: 0, Size: 4}) // keine Daten → Laden scheitert → verworfen
	for _, w := range []string{"GET ", "POST", "HEAD", "PUT ", "OPTI", "CONN", "SSH-", "\x13Bit"} {
		a.jeq(uint32(w[0])<<24|uint32(w[1])<<16|uint32(w[2])<<8|uint32(w[3]), "take", "")
	}
	a.add(and(0xffffff00))
	a.jeq(0x17030300, "drop2", "") // laufende TLS-Daten
	a.jeq(0x16030100, "hello", "")
	a.jeq(0x16030300, "hello", "")
	a.add(bpf.LoadScratch{Dst: bpf.RegA, N: 0})
	a.jeq(1, "take", "drop2")
	a.label("hello")
	a.add(bpf.LoadIndirect{Off: 5, Size: 1})
	a.jeq(1, "take", "drop2")

	// X = Anfang des UDP-Kopfs
	a.label("udp")
	a.add(bpf.LoadIndirect{Off: 8, Size: 4})
	a.jeq(0x01000000, "wg", "")
	a.add(and(0xffffff00))
	a.jeq(0x64313a00, "take", "") // "d1:"
	a.add(bpf.LoadIndirect{Off: 8, Size: 1}, and(0xf0))
	a.jeq(0xc0, "qver", "")
	a.jeq(0xd0, "qver", "")
	a.add(bpf.LoadIndirect{Off: 12, Size: 4})
	a.jeq(0x2112A442, "take", "drop2")
	a.label("qver")
	a.add(bpf.LoadIndirect{Off: 9, Size: 4})
	a.jeq(quicV1, "take", "")
	a.jeq(quicV2, "take", "drop2")
	a.label("wg")
	a.add(bpf.LoadIndirect{Off: 4, Size: 2})
	a.jeq(156, "take", "drop2")
	a.label("take")
	a.add(bpf.RetConstant{Val: snapLen})
	a.label("drop2")
	a.add(bpf.RetConstant{Val: 0})
	return a.build()
}
