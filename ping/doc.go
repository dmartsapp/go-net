// Package ping sends ICMP echo requests and reports what comes back, without
// root on the systems that allow it.
//
// Run takes addresses. Look names up first, with go-net's dns package or any
// other way, so that the lookup has its own time limit and the address family
// is chosen there:
//
//	addrs, err := dns.Lookup(ctx, "example.com", "ip")
//	if err != nil {
//		return err
//	}
//	p := &ping.Pinger{Count: 4, Timeout: 2 * time.Second}
//	replies, err := p.Run(ctx, addrs...)
//	fmt.Println(ping.Summarize(replies))
//
// Run can be stopped through its context. It then returns at once with every
// request that had finished, so a caller can still print statistics after
// Ctrl+C. Pinger.OnReply reports each request as it finishes.
//
// # What comes back
//
// Each request ends as one [Reply]. Its Err tells the outcomes apart: nil for
// an echo reply, [ErrNoReply] when nothing came back in time, an [*ICMPError]
// when a router or the destination answered with an ICMP error (destination
// unreachable, time exceeded, packet too big), a [*SocketError] when no ICMP
// socket could be opened, and otherwise the error sending failed with.
//
// # Sockets and privileges
//
// Run uses the system's unprivileged ICMP datagram socket where there is one:
// on Linux (for the groups in the net.ipv4.ping_group_range sysctl, which most
// distributions open to everyone), Android, macOS and iOS. Windows has no such
// socket, but its raw ICMP socket needs no administrator, so Run uses that.
//
// FreeBSD, NetBSD, OpenBSD, DragonFly, Solaris, illumos and AIX have no
// unprivileged ICMP socket, so there only root can ping, as with their own
// ping(8). When the datagram socket is refused, Run tries a raw socket, which
// works for a process that has the privilege. Run never asks for privileges.
// Pinger.Raw skips the datagram socket.
//
// One socket is opened for each address family (and each source address) a run
// needs, and shared by all of that run's requests.
//
// ICMP errors and the reply's TTL depend on the socket:
//
//   - Linux datagram socket: both. ICMP errors arrive on the socket's error
//     queue (IP_RECVERR), which Run reads.
//   - macOS datagram socket and raw sockets on Unix: both, where the system
//     delivers them.
//   - Windows: no TTL; ICMP errors where the system delivers them to the raw
//     socket.
package ping
