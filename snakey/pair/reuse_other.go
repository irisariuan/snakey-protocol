//go:build !unix

package pair

import "syscall"

func reusePort(network, address string, c syscall.RawConn) error { return nil }
