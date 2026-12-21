package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Resolver looks names and addresses up the way every other program on the
// machine does: through the system's resolver, with its hosts file, search
// domains and DNS servers, as the net package's "Name Resolution" section
// describes. Its zero value is ready to use, and one Resolver can be used by
// several goroutines at the same time.
type Resolver struct {
	// Source picks the local address the lookup's queries leave from (see
	// go-net's iface module). Setting it makes the lookup use Go's own
	// resolver, which reads the same configuration: the system's resolver
	// cannot be told where to send from.
	Source func(dst netip.Addr) (netip.Addr, error)
}

// Lookup is [Resolver.Lookup] with the zero Resolver: the system's resolver,
// from the address the system picks.
func Lookup(ctx context.Context, host, network string) ([]netip.Addr, error) {
	return (&Resolver{}).Lookup(ctx, host, network)
}

// Reverse is [Resolver.Reverse] with the zero Resolver: the system's
// resolver.
func Reverse(ctx context.Context, addr netip.Addr) ([]string, error) {
	return (&Resolver{}).Reverse(ctx, addr)
}

// Lookup returns the addresses of host, a name or an IP address, for network
// "ip" (IPv4 and IPv6), "ip4" or "ip6"; "" means "ip". An IP address is
// returned as it is (if of the family asked for) without a lookup. A name is
// completed with the search domains as the system does.
//
// The addresses come back in the resolver's order, without repeats, and with
// IPv4-mapped IPv6 addresses as IPv4. An error means there is no address of the
// family asked for; it is a *net.DNSError when the resolver says so (IsNotFound
// for a name that does not exist or has no address of the family, IsTimeout for
// a timeout), and a plain error for an unknown network.
//
// ctx bounds the lookup: Lookup adds no time limit of its own beyond the
// resolver's (on Linux, resolv.conf's timeout and attempts), so give ctx a
// deadline to limit how long it may take.
func (r *Resolver) Lookup(ctx context.Context, host, network string) ([]netip.Addr, error) {
	name := map[string]string{"ip": "IP", "ip4": "IPv4", "ip6": "IPv6"}
	if network == "" {
		network = "ip"
	}
	if name[network] == "" {
		return nil, fmt.Errorf("dns: unknown network %q (want ip, ip4 or ip6)", network)
	}
	// An address of the other family gets the error below, clearer than the
	// resolver's for a literal.
	var found []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		found = []netip.Addr{a}
	} else if found, err = r.resolver().LookupNetIP(ctx, network, host); err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(found))
	seen := make(map[netip.Addr]bool, len(found))
	for _, a := range found {
		a = a.Unmap()
		if seen[a] || network == "ip4" && !a.Is4() || network == "ip6" && !a.Is6() {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no " + name[network] + " address", Name: host, IsNotFound: true}
	}
	return out, nil
}

// Reverse returns the names addr maps back to: its PTR records, asked for
// under ReverseName(addr). ctx bounds the lookup.
//
// An address without a PTR record is an error, a *net.DNSError with IsNotFound
// set: many addresses have none, and knowing that is usually why one asks. As
// with net.Resolver.LookupAddr, names can come together with an error about
// records the resolver dropped as malformed; the names are still good.
func (r *Resolver) Reverse(ctx context.Context, addr netip.Addr) ([]string, error) {
	if !addr.IsValid() {
		return nil, fmt.Errorf("dns: no address to look up")
	}
	addr = addr.Unmap()
	names, err := r.resolver().LookupAddr(ctx, addr.String())
	if len(names) == 0 && err == nil {
		err = &net.DNSError{Err: "no PTR record", Name: addr.String(), IsNotFound: true}
	}
	return names, err
}

func (r *Resolver) resolver() *net.Resolver {
	if r.Source == nil {
		return net.DefaultResolver
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, server string) (net.Conn, error) {
		var d net.Dialer
		if err := bindSource(&d, network, server, r.Source); err != nil {
			return nil, err
		}
		conn, err := d.DialContext(ctx, network, server)
		if err == nil {
			reportUnreachable(conn)
		}
		return conn, err
	}}
}

// bindSource sets d's local address for a dial to server ("address:port") over
// network ("udp", "tcp6", ...), as source picks it.
func bindSource(d *net.Dialer, network, server string, source func(netip.Addr) (netip.Addr, error)) error {
	if source == nil {
		return nil
	}
	ap, err := netip.ParseAddrPort(server)
	if err != nil {
		return fmt.Errorf("dns: cannot bind a source address for %s: %w", server, err)
	}
	src, err := source(ap.Addr().Unmap())
	if err != nil || !src.IsValid() {
		return err
	}
	ip, zone := src.Unmap().AsSlice(), src.Zone()
	if strings.HasPrefix(network, "tcp") {
		d.LocalAddr = &net.TCPAddr{IP: ip, Zone: zone}
	} else {
		d.LocalAddr = &net.UDPAddr{IP: ip, Zone: zone}
	}
	return nil
}

// ReverseName is the name a PTR query for addr is asked under, fully
// qualified: the address reversed, under in-addr.arpa (IPv4) or ip6.arpa
// (IPv6, one label per hex digit), as RFC 1035 section 3.5 and RFC 3596
// section 2.5 say:
//
//	192.0.2.1   -> 1.2.0.192.in-addr.arpa.
//	2001:db8::1 -> 1.0.0.0.(...28 more digits...).8.b.d.0.1.0.0.2.ip6.arpa.
//
// An IPv4-mapped IPv6 address is asked for as the IPv4 address it holds, as
// resolvers do. A zone (fe80::1%eth0) is ignored. addr must be valid; the zero
// netip.Addr gives a name of all zeros under ip6.arpa.
func ReverseName(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	var sb strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", b[i]&0x0f, b[i]>>4)
	}
	sb.WriteString("ip6.arpa.")
	return sb.String()
}
