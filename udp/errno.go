package udp

import (
	"errors"
	"slices"
	"syscall"
)

// isRefused reports whether err is the system's report of an ICMP "port
// unreachable" for the connected socket. errors.Is is not enough on Windows,
// whose socket errors are numbers of their own.
func isRefused(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && slices.Contains(refused, errno)
}
