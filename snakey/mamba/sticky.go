package mamba

import (
	"errors"
	"net/netip"
	"os"
	"syscall"
)

// Replies from the address the client dialed.
//
// A server socket bound to the wildcard address (0.0.0.0 or ::) leaves the
// source address of each reply to the kernel, which picks it from the
// route back to the client. When that is not the address the client sent
// to, the reply is lost: a client at home that dials the router's public
// address gets the answer from the router's LAN address, and its connected
// socket throws it away (the router shows the device connected, the client
// times out waiting for message 2).
//
// So a wildcard server asks the kernel for the destination address of each
// datagram (IP_PKTINFO, IPV6_RECVPKTINFO), keeps it per session and puts it
// back as the source of everything it sends to that session, as
// wireguard-go does (golang.zx2c4.com/wireguard/conn, sticky_linux.go).
// The IPv4 interface index is left 0, so routing (and any policy routing)
// still picks the way out; see ip(7) and ip_cmsg_send in the kernel's
// net/ipv4/ip_sockglue.c.

// local is the address a session's packets arrive at. The zero value means
// "let the kernel choose".
type local struct {
	addr netip.Addr
	// ifindex is the interface they arrive on; it is sent back only for
	// IPv6 link-local addresses, which need it.
	ifindex uint32
}

func (l local) ok() bool { return l.addr.IsValid() }

// sourceRefused reports the error a send gets when the source it names is
// no longer an address of this machine (EINVAL on Linux, from
// ip_route_output_key_hash_rcu / ip6_datagram_send_ctl; EADDRNOTAVAIL on
// the BSDs).
func sourceRefused(err error) bool {
	var se *os.SyscallError
	if !errors.As(err, &se) {
		return false
	}
	return se.Err == syscall.EINVAL || se.Err == syscall.EADDRNOTAVAIL
}
