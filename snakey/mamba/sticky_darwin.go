package mamba

import "golang.org/x/sys/unix"

// ipRecvPktinfo turns on IP_PKTINFO control messages for received
// datagrams. Darwin names the option IP_RECVPKTINFO (same value as
// IP_PKTINFO; xnu bsd/netinet/ip_input.c ip_savecontrol).
const ipRecvPktinfo = unix.IP_RECVPKTINFO
