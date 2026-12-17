package mamba

import "golang.org/x/sys/windows"

// platformQueueFull: on Windows a socket never returns syscall.ENOBUFS,
// a value that Go makes up there. Winsock's code is WSAENOBUFS (10055):
// "No buffer space available ... because the system lacked sufficient
// buffer space or because a queue was full" (Microsoft, Windows Sockets
// Error Codes).
var platformQueueFull = []error{windows.WSAENOBUFS}
