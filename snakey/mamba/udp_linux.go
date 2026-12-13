package mamba

import (
	"errors"
	"net"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// oobSize is room for one UDP_GRO or UDP_SEGMENT control message (the
// kernel reports GRO as an int) and one IP_PKTINFO / IPV6_PKTINFO.
var oobSize = unix.CmsgSpace(4) + stickyOOB

// enableOffload turns on GRO for reads and checks whether the kernel
// supports GSO for sends (as wireguard-go's supportsUDPOffload does).
func enableOffload(conn *net.UDPConn) (tx, rx bool) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return false, false
	}
	rc.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
		_, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
		tx = err == nil
		v, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		rx = err == nil && v == 1
	})
	return tx, rx
}

// groSize returns the size of the datagrams the kernel joined into one
// read, or 0.
func groSize(oob []byte) int {
	for len(oob) > unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO && len(data) >= 2 {
			return int(*(*uint16)(unsafe.Pointer(&data[0])))
		}
		oob = rest
	}
	return 0
}

// setGSO appends a UDP_SEGMENT control message for datagrams of size seg.
func setGSO(oob []byte, seg uint16) []byte {
	space := unix.CmsgSpace(2)
	if cap(oob)-len(oob) < space {
		return oob
	}
	start := len(oob)
	oob = oob[:start+space]
	clear(oob[start:])
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[start]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	*(*uint16)(unsafe.Pointer(&oob[start+unix.CmsgLen(0)])) = seg
	return oob
}

// gsoRefused reports the error a send with UDP_SEGMENT gets when the
// interface has no checksum offload (EIO, see udp(7)).
func gsoRefused(err error) bool {
	var se *os.SyscallError
	return errors.As(err, &se) && se.Err == unix.EIO
}

// forceBuffers sets the socket buffers past the system's limit
// (net.core.rmem_max) where the process may (CAP_NET_ADMIN), as
// wireguard-go does.
func forceBuffers(conn *net.UDPConn) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return
	}
	rc.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBuffer)
		unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBuffer)
	})
}
