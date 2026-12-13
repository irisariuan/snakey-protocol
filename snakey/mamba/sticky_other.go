//go:build !linux && !darwin

package mamba

import "net"

const stickyOOB = 0

func enableSticky(*net.UDPConn) bool          { return false }
func localFrom([]byte) local                  { return local{} }
func appendSource(oob []byte, _ local) []byte { return oob }
