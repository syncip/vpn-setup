//go:build linux

package dpi

import (
	"errors"
	"fmt"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
)

// Capture liest Verbindungsanfänge auf allen Schnittstellen (vor der NAT auf wg0/tun, danach auf eth0 bzw.
// den Ausgängen) und meldet sie, bis stop geschlossen wird. Rein lesend: Pakete werden nicht aufgehalten.
func Capture(stop <-chan struct{}, hit func(Key, Hit)) error {
	prog, err := Filter()
	if err != nil {
		return err
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return err
	}
	flt := make([]syscall.SockFilter, len(raw))
	for i, r := range raw {
		flt[i] = syscall.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	// Protokoll 0: Es kommt nichts an, bevor der Filter sitzt; erst Bind schaltet den Empfang ein.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("Mitschnitt öffnen (CAP_NET_RAW nötig): %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.AttachLsf(fd, flt); err != nil {
		return fmt.Errorf("Filter setzen: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	tv := syscall.NsecToTimeval(int64(500 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	const all = syscall.ETH_P_ALL
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: all<<8 | all>>8}); err != nil {
		return fmt.Errorf("Mitschnitt starten: %w", err)
	}
	s := NewSniffer()
	buf := make([]byte, 70<<10)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			// ENETDOWN: eine Schnittstelle ging aus – die übrigen laufen weiter
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.ENOBUFS) {
				continue
			}
			return fmt.Errorf("Mitschnitt lesen: %w", err)
		}
		if k, h, ok := s.Feed(buf[:n], time.Now()); ok {
			hit(k, h)
		}
	}
}
