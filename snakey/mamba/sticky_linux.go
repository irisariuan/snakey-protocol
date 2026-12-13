package mamba

import "golang.org/x/sys/unix"

// ipRecvPktinfo turns on IP_PKTINFO control messages for received
// datagrams (ip(7)).
const ipRecvPktinfo = unix.IP_PKTINFO
