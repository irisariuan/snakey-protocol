package cobra

import "golang.org/x/sys/unix"

// setCongestion picks the kernel's congestion control for a socket. A
// kernel without the named algorithm (an Asuswrt-Merlin router has only
// CUBIC) refuses it, and the socket keeps the system default.
func setCongestion(fd int, name string) {
	if name == "" {
		return
	}
	unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, name)
}

// Congestion returns the congestion control a lane really uses.
func congestionOf(fd int) string {
	s, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err != nil {
		return ""
	}
	return s
}
