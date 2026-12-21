//go:build !windows

package udp

import "net"

// reportUnreachable does nothing here: the system reports a closed port on a
// connected UDP socket as ECONNREFUSED already.
func reportUnreachable(net.Conn) {}
