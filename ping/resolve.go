package ping

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// Resolve looks up the addresses of host, a name or an IP address, for network
// "ip" (IPv4 and IPv6), "ip4" or "ip6"; "" means "ip". ctx bounds the lookup:
// give it a deadline to limit how long the lookup may take.
//
// The addresses come back in the resolver's order, without repeats, and with
// IPv4-mapped IPv6 addresses as IPv4. An error means there is no address of
// the requested family.
func Resolve(ctx context.Context, host, network string) ([]netip.Addr, error) {
	return resolve(ctx, net.DefaultResolver, host, network)
}

func resolve(ctx context.Context, r *net.Resolver, host, network string) ([]netip.Addr, error) {
	name := map[string]string{"ip": "IP", "ip4": "IPv4", "ip6": "IPv6"}
	if network == "" {
		network = "ip"
	}
	if name[network] == "" {
		return nil, fmt.Errorf("ping: unknown network %q (want ip, ip4 or ip6)", network)
	}
	// An address of the other family gets the error below, clearer than the
	// resolver's for a literal.
	var found []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		found = []netip.Addr{a}
	} else if found, err = r.LookupNetIP(ctx, network, host); err != nil {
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
