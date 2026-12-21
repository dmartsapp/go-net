package dns

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// Windows' report of a closed port reads as the refusal other systems give.
func TestUnreachableReadsAsRefused(t *testing.T) {
	err := unreachable(&net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("wsarecv", syscall.WSAECONNRESET)})
	if !errors.Is(err, syscall.ECONNREFUSED) || ShortError(err) != "connection refused" {
		t.Fatalf("got %v (%q), want connection refused", err, ShortError(err))
	}
	timeout := &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
	if got := unreachable(timeout); got != error(timeout) {
		t.Fatalf("a timeout changed to %v", got)
	}
}
