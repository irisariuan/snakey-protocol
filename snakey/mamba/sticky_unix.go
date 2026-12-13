//go:build linux || darwin

package mamba

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// stickyOOB is room for one received or sent IP_PKTINFO / IPV6_PKTINFO.
var stickyOOB = unix.CmsgSpace(unix.SizeofInet6Pktinfo)

// enableSticky asks the kernel to report the destination address of each
// datagram. It reports whether that worked.
func enableSticky(conn *net.UDPConn) bool {
	rc, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	la, _ := conn.LocalAddr().(*net.UDPAddr)
	v6 := la != nil && la.IP.To4() == nil
	var serr error
	rc.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipRecvPktinfo, 1)
		}
	})
	return serr == nil
}

// localFrom finds the destination address in a datagram's control
// messages.
func localFrom(oob []byte) local {
	for len(oob) > unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return local{}
		}
		switch {
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO && len(data) >= unix.SizeofInet4Pktinfo:
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&data[0]))
			// Addr is the destination in the IP header, on Linux and
			// on Darwin alike (Spec_dst is Linux-only).
			return local{addr: netip.AddrFrom4(info.Addr), ifindex: uint32(info.Ifindex)}
		case hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO && len(data) >= unix.SizeofInet6Pktinfo:
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&data[0]))
			return local{addr: netip.AddrFrom16(info.Addr), ifindex: info.Ifindex}
		}
		oob = rest
	}
	return local{}
}

// appendSource appends a control message that makes l the source address
// of a send. oob must have room for it, or it is left as it is.
func appendSource(oob []byte, l local) []byte {
	if !l.ok() {
		return oob
	}
	var (
		level, typ, size int
	)
	if l.addr.Is4() {
		level, typ, size = unix.IPPROTO_IP, unix.IP_PKTINFO, unix.SizeofInet4Pktinfo
	} else {
		level, typ, size = unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, unix.SizeofInet6Pktinfo
	}
	space := unix.CmsgSpace(size)
	if cap(oob)-len(oob) < space {
		return oob
	}
	start := len(oob)
	oob = oob[:start+space]
	clear(oob[start:])
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[start]))
	hdr.Level = int32(level)
	hdr.Type = int32(typ)
	hdr.SetLen(unix.CmsgLen(size))
	data := unsafe.Pointer(&oob[start+unix.CmsgLen(0)])
	if l.addr.Is4() {
		info := (*unix.Inet4Pktinfo)(data)
		info.Spec_dst = l.addr.As4()
	} else {
		info := (*unix.Inet6Pktinfo)(data)
		info.Addr = l.addr.As16()
		if l.addr.IsLinkLocalUnicast() {
			info.Ifindex = l.ifindex
		}
	}
	return oob
}
