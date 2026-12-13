//go:build !linux

package mamba

import "net"

// oobSize is room for one IP_PKTINFO / IPV6_PKTINFO, where there is one.
var oobSize = stickyOOB

func enableOffload(*net.UDPConn) (tx, rx bool) { return false, false }
func groSize([]byte) int                       { return 0 }
func setGSO(oob []byte, _ uint16) []byte       { return oob }
func gsoRefused(error) bool                    { return false }

func forceBuffers(*net.UDPConn) {}
