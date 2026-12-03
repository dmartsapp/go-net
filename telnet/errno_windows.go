package telnet

import "syscall"

// Windows socket errors (winerror.h).
var (
	refused     = []syscall.Errno{10061}        // WSAECONNREFUSED
	unreachable = []syscall.Errno{10065, 10051} // WSAEHOSTUNREACH, WSAENETUNREACH
)
