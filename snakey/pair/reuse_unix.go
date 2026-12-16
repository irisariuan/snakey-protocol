//go:build unix

package pair

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// reusePort lets the mDNS socket share port 5353 with the system's own
// responder (avahi, mDNSResponder), which sets the same options.
func reusePort(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
			return
		}
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
	if err != nil {
		return err
	}
	return serr
}
