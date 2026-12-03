// Package dns looks names up, both ways, and asks DNS servers directly.
//
// Two kinds of lookup:
//
//   - Through the system's resolver, as every program on the machine does
//     (hosts file, search domains, the configured servers): Lookup for a
//     name's addresses, Reverse for an address's names (PTR records). This is
//     what shint does before checking a host, and what its rdns command shows.
//   - Directly, as dig does: a Client asks servers a question of any record
//     type and returns their whole answer, with the response code, the flags
//     and every section. Over UDP, and TCP when the answer is truncated;
//     replies that do not answer the question are ignored, not believed. This
//     is shint's dns command. FindZone finds the zone a name belongs to and its
//     name servers.
//
// Everything takes a context: cancel it (Ctrl+C) or give it a deadline to end a
// lookup early.
//
//	addrs, err := dns.Lookup(ctx, "example.com", "ip")
//	names, err := dns.Reverse(ctx, netip.MustParseAddr("1.1.1.1"))
//
//	c := &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}}
//	a, err := c.Query(ctx, "example.com", dnsmessage.TypeMX)
//	if err == nil && a.Err() == nil {
//		for _, r := range dns.Records(a.Msg.Answers) {
//			fmt.Println(r.Name, r.TTL, r.Type, r.Data)
//		}
//	}
package dns
