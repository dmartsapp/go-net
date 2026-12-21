//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !windows

package iface

import "net"

// kinds marks the loopback interface, which the kernel flags; nothing else
// these systems tell an unprivileged program (Solaris answers DLPI's type
// question only with net_rawaccess) has been seen yet.
func kinds(links []Link) {
	for i := range links {
		if links[i].Flags&net.FlagLoopback != 0 {
			links[i].Kind = "loopback"
		}
	}
}
