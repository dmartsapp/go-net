package udp

import "syscall"

// Windows socket errors (winerror.h): WSAECONNREFUSED, WSAECONNRESET. A closed
// UDP port is WSAECONNRESET, now that reportUnreachable turns the report on.
var refused = []syscall.Errno{10061, 10054}
