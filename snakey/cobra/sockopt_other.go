//go:build !linux && !darwin

package cobra

import (
	"net"
	"syscall"
)

func tuneConn(c net.Conn, congestion string) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
}

func control(next func(network, address string, c syscall.RawConn) error, congestion string) func(string, string, syscall.RawConn) error {
	return next
}

func congestionOf(fd int) string { return "" }
