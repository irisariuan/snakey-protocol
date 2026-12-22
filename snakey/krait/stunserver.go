package krait

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// STUNServer answers STUN Binding requests with the address each came
// from. It is for a meeting point that brings its own STUN server, so that
// Krait needs nobody else's.
//
// An answer is at most 24 bytes longer than its question, so the server is
// of no use for making floods bigger.
type STUNServer struct{ conns []*net.UDPConn }

// ListenSTUN starts a STUN server on a UDP address, e.g. ":3478".
func ListenSTUN(addr string) (*STUNServer, error) {
	s := &STUNServer{}
	var errs []error
	for _, n := range []string{"udp4", "udp6"} {
		pc, err := net.ListenPacket(n, addr)
		if err != nil {
			// 10048 is WSAEADDRINUSE; Go's syscall.EADDRINUSE is not it.
			if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048)) {
				s.Close() // half a server would look like a working one
				return nil, err
			}
			errs = append(errs, err) // no such IP version here, or not for this address
			continue
		}
		c := pc.(*net.UDPConn)
		s.conns = append(s.conns, c)
		// Answers must come from the address that was asked, which on a
		// machine with several is not always the one the system would
		// pick. So ask for it (not possible on Windows; it goes without).
		if n == "udp4" {
			p := ipv4.NewPacketConn(c)
			p.SetControlMessage(ipv4.FlagDst, true)
			go serveSTUN(func(b []byte) (int, net.Addr, func([]byte), error) {
				n, cm, from, err := p.ReadFrom(b)
				return n, from, func(answer []byte) {
					out := &ipv4.ControlMessage{}
					if cm != nil {
						out.Src = cm.Dst
					}
					p.WriteTo(answer, out, from)
				}, err
			})
		} else {
			p := ipv6.NewPacketConn(c)
			p.SetControlMessage(ipv6.FlagDst, true)
			go serveSTUN(func(b []byte) (int, net.Addr, func([]byte), error) {
				n, cm, from, err := p.ReadFrom(b)
				return n, from, func(answer []byte) {
					out := &ipv6.ControlMessage{}
					if cm != nil {
						out.Src = cm.Dst
					}
					p.WriteTo(answer, out, from)
				}, err
			})
		}
	}
	if len(s.conns) == 0 {
		return nil, errors.Join(errs...)
	}
	return s, nil
}

// Addr is the address of the first socket.
func (s *STUNServer) Addr() net.Addr { return s.conns[0].LocalAddr() }

// Close stops the server.
func (s *STUNServer) Close() error {
	var errs []error
	for _, c := range s.conns {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}

func serveSTUN(read func([]byte) (n int, from net.Addr, reply func([]byte), err error)) {
	buf := make([]byte, 1500)
	for {
		n, addr, reply, err := read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Millisecond) // whatever it is, do not spin on it
			continue
		}
		from, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		if m, ok := parseSTUN(buf[:n]); ok && m.typ == bindingRequest {
			b := newSTUN(bindingSuccess, m.id)
			ap := from.AddrPort()
			b.addAddr(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			b.setLen(0)
			reply(b.b)
		}
	}
}
