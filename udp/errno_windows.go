package udp

import "syscall"

// Windows socket errors (winerror.h): WSAECONNREFUSED, WSAECONNRESET. Go turns
// the reset report off for UDP sockets, so it rarely arrives.
var refused = []syscall.Errno{10061, 10054}
