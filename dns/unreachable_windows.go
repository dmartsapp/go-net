package dns

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

// reportUnreachable turns back on, for a UDP conn, Windows' report that a
// datagram reached a closed port (SIO_UDP_CONNRESET). Go turns it off for
// every UDP socket (go.dev/issue/5834), so a server with nothing on its port
// could only time out. It must come after the dial: Go turns the report off
// when it sets the socket up, after a Dialer's Control has run.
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

// unreachable gives a read on a connected UDP socket that failed because the
// port is closed the error other systems give: Windows says WSAECONNRESET
// ("an existing connection was forcibly closed"), the others ECONNREFUSED.
func unreachable(err error) error {
	var op *net.OpError
	if errors.As(err, &op) && errors.Is(op.Err, syscall.WSAECONNRESET) {
		c := *op
		c.Err = syscall.ECONNREFUSED
		return &c
	}
	return err
}
