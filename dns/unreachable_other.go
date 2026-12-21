//go:build !windows

package dns

import "net"

// reportUnreachable does nothing here: the system reports a closed port on a
// connected UDP socket as ECONNREFUSED already.
func reportUnreachable(net.Conn) {}

// unreachable returns err as it is: the system already says ECONNREFUSED.
func unreachable(err error) error { return err }
