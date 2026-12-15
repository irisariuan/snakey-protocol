//go:build linux || darwin

package cobra

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// tuneConn sets the options every lane gets: TCP_NOTSENT_LOWAT (Linux
// 3.12+, macOS) and, on Linux, the congestion control asked for.
func tuneConn(c net.Conn, congestion string) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	tc.SetNoDelay(true)
	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	rc.Control(func(fd uintptr) { tuneFD(fd, congestion) })
}

func tuneFD(fd uintptr, congestion string) {
	unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, notSentLowat)
	setCongestion(int(fd), congestion)
}

// control is a net.Dialer Control that tunes the socket before it
// connects, after the caller's own control.
func control(next func(network, address string, c syscall.RawConn) error, congestion string) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if next != nil {
			if err := next(network, address, c); err != nil {
				return err
			}
		}
		return c.Control(func(fd uintptr) { tuneFD(fd, congestion) })
	}
}
