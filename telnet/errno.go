package telnet

import (
	"errors"
	"slices"
	"syscall"
)

// isErrno reports whether err comes from one of the system errors in list.
// errors.Is is not enough on Windows, where the socket errors (WSAE...) are
// numbers of their own that never equal syscall's ECONNREFUSED and the like.
func isErrno(err error, list []syscall.Errno) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && slices.Contains(list, errno)
}
