//go:build !windows

package udp

import "syscall"

var refused = []syscall.Errno{syscall.ECONNREFUSED}
