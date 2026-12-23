// Package inside lets a server's own program talk to the next server of its
// chain (package hop) through the session with it, without the system's
// network: both servers usually have the same tunnel address, so the
// system would deliver a packet for the next one to itself.
package inside

import (
	"context"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/irisariuan/snakey-protocol/snakey/hop"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// The addresses this program has towards the NAT. Nobody else can have
// them: the IPv4 dummy address (RFC 7600) and one of the discard-only
// block (RFC 6666).
var (
	addr4 = netip.MustParseAddr("192.0.0.8")
	addr6 = netip.MustParseAddr("100::8")
)

// Stack is a small network stack behind a hop.Next.
type Stack struct {
	dev tun.Device
	net *netstack.Net
}

// New attaches a stack to n.
func New(n *hop.Next) (*Stack, error) {
	// Any session takes packets of this size.
	dev, nt, err := netstack.CreateNetTUN([]netip.Addr{addr4, addr6}, nil, 1280)
	if err != nil {
		return nil, err
	}
	send := n.Inside(addr4, addr6, func(b []byte) { dev.Write([][]byte{b}, 0) })
	go func() {
		bufs, sizes := [][]byte{make([]byte, tunnel.MaxMTU+64)}, []int{0}
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
			send(bufs[0][:sizes[0]])
		}
	}()
	return &Stack{dev: dev, net: nt}, nil
}

// DialContext connects to an address at the next server.
func (s *Stack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.net.DialContext(ctx, network, address)
}

// Close ends every connection.
func (s *Stack) Close() error { return s.dev.Close() }
