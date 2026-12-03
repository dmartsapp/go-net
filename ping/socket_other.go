//go:build !linux

package ping

import "golang.org/x/net/icmp"

// listenDgram opens the unprivileged ICMP datagram socket, on the systems
// that have one (macOS and iOS; elsewhere it fails, and Run tries a raw one).
func (s *socket) listenDgram(laddr string) error {
	c, err := icmp.ListenPacket(s.fam.dgram, laddr)
	if err != nil {
		return err
	}
	s.conn, s.p4, s.p6 = c, c.IPv4PacketConn(), c.IPv6PacketConn()
	return nil
}
