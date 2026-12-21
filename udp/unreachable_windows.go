package udp

import (
	"net"
	"syscall"
	"unsafe"
)

// reportUnreachable turns back on, for conn, Windows' report that a datagram
// reached a closed port (SIO_UDP_CONNRESET). Go turns it off for every UDP
// socket (go.dev/issue/5834), and without it a closed port can only time out.
// It must come after the dial: Go turns the report off when it sets the
// socket up, after a Dialer's Control has run. With it on, a read on the
// connected socket fails with WSAECONNRESET once the port-unreachable message
// arrives, which isRefused counts as refused.
func reportUnreachable(conn net.Conn) {
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		return
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		on, ret := uint32(1), uint32(0)
		_ = syscall.WSAIoctl(syscall.Handle(fd), syscall.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&on)), uint32(unsafe.Sizeof(on)), nil, 0, &ret, nil, 0) //nolint:gosec // G103: the ioctl reads on, as Go's own does
	})
}
