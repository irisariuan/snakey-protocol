package krait

import (
	"errors"
	"net"
	"net/netip"
	"time"
)

// ServeSTUN answers STUN Binding requests on c with the address each came
// from, until c is closed. It is for a meeting point that brings its own
// STUN server, so that Krait needs nobody else's.
//
// An answer is at most 24 bytes longer than its question, so the server is
// of no use for making floods bigger.
func ServeSTUN(c *net.UDPConn) error {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			time.Sleep(time.Millisecond) // whatever it is, do not spin on it
			continue
		}
		if m, ok := parseSTUN(buf[:n]); ok && m.typ == bindingRequest {
			b := newSTUN(bindingSuccess, m.id)
			b.addAddr(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
			b.setLen(0)
			c.WriteToUDPAddrPort(b.b, from)
		}
	}
}
