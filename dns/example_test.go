package dns_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dmartsapp/go-net/dns"
)

// A name's addresses through the system's resolver, then its mail servers
// asked of 1.1.1.1 directly, as dig would.
func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addrs, err := dns.Lookup(ctx, "example.com", "ip")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addrs)

	c := &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}}
	a, err := c.Query(ctx, "example.com", dnsmessage.TypeMX)
	if err != nil {
		log.Fatal(err) // no server answered
	}
	if err := a.Err(); err != nil {
		log.Fatal(err) // NXDOMAIN, or no MX records
	}
	for _, r := range dns.Records(a.Msg.Answers) {
		fmt.Println(r.Name, r.TTL, r.Type, r.Data)
	}
}

// serve answers every A question with 192.0.2.1, and every other question with
// no records, on a UDP port of 127.0.0.1: a DNS server to ask in the examples.
func serve() (netip.AddrPort, func()) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			r := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true, RecursionDesired: q.RecursionDesired},
				Questions: q.Questions,
			}
			if q.Questions[0].Name.String() == "nowhere.example." {
				r.RCode = dnsmessage.RCodeNameError
			} else if q.Questions[0].Type == dnsmessage.TypeA {
				r.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
				}}
			}
			out, _ := r.Pack()
			_, _ = pc.WriteTo(out, from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), func() { _ = pc.Close() }
}

func ExampleClient() {
	server, stop := serve()
	defer stop()

	c := &dns.Client{Servers: []netip.AddrPort{server}, Timeout: 2 * time.Second}
	a, err := c.Query(context.Background(), "www.example", dnsmessage.TypeA)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(dns.RCodeName(a.Msg.RCode), dns.Flags(a.Msg.Header), a.Transport)
	for _, r := range dns.Records(a.Msg.Answers) {
		fmt.Println(r.Name, r.TTL, r.Type, r.Data)
	}
	// Output:
	// NOERROR [qr aa rd] udp
	// www.example. 300 A 192.0.2.1
}

func ExampleClient_Query() {
	server, stop := serve()
	defer stop()
	c := &dns.Client{Servers: []netip.AddrPort{server}}
	ctx := context.Background()

	for _, q := range []struct {
		name string
		t    dns.Type
	}{{"www.example", dnsmessage.TypeA}, {"www.example", dnsmessage.TypeMX}, {"nowhere.example", dnsmessage.TypeA}} {
		a, err := c.Query(ctx, q.name, q.t)
		if err != nil {
			log.Fatal(err) // no server answered at all
		}
		fmt.Println(dns.TypeName(q.t), q.name+":", a.Err())
	}
	// Output:
	// A www.example: <nil>
	// MX www.example: no MX records: www.example. exists but has none of this type
	// A nowhere.example: no such domain (NXDOMAIN): nowhere.example. does not exist
}

// The PTR records of an address, asked of a server directly: dig -x @server.
func ExampleClient_Query_ptr() {
	c := &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}}
	a, err := c.Query(context.Background(), dns.ReverseName(netip.MustParseAddr("8.8.8.8")), dnsmessage.TypePTR)
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range dns.Records(a.Msg.Answers) {
		fmt.Println(r.Data) // dns.google.
	}
}

func ExampleClient_FindZone() {
	var c dns.Client // the system's DNS servers
	z, err := c.FindZone(context.Background(), "www.example.com")
	if err != nil {
		log.Fatal(err)
	}
	if z == nil {
		fmt.Println("an address or a single label: no zone")
		return
	}
	fmt.Println(z.Name, z.Nameservers) // example.com [a.iana-servers.net b.iana-servers.net]
}

func ExampleZone() {
	var c dns.Client
	for _, host := range []string{"localhost", "192.0.2.1", "mail.example.org"} {
		z, err := c.FindZone(context.Background(), host)
		var none *dns.NoZoneError
		switch {
		case errors.As(err, &none):
			fmt.Println(host, "has no zone")
		case err != nil:
			fmt.Println(host, err)
		case z == nil:
			fmt.Println(host, "is not a name with a zone")
		default:
			fmt.Println(host, "is in", z.Name, "served by", z.Nameservers)
		}
	}
}

func ExampleAnswer() {
	server, stop := serve()
	defer stop()
	dead := netip.MustParseAddrPort("127.0.0.1:9") // nothing listens: refused, or no answer
	c := &dns.Client{Servers: []netip.AddrPort{dead, server}, Timeout: time.Second}
	a, err := c.Query(context.Background(), "www.example", dnsmessage.TypeA)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(a.Name, dns.TypeName(a.Type), a.Server == server, len(a.Skipped), a.RetriedTCP)
	// Output: www.example. A true 1 false
}

func ExampleAnswer_Err() {
	a, err := dns.HostsAnswer("printer.lan.", dnsmessage.TypeAAAA, []netip.Addr{netip.MustParseAddr("192.168.1.40")})
	if err != nil {
		log.Fatal(err)
	}
	var none *dns.NoRecordsError
	if err := a.Err(); errors.As(err, &none) {
		fmt.Println("no", dns.TypeName(none.Type), "for", none.Name)
	}
	// Output: no AAAA for printer.lan.
}

func ExampleHostsAnswer() {
	name := "localhost."
	a, err := dns.HostsAnswer(name, dnsmessage.TypeA, dns.HostsFile(name))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(a.Transport, dns.Flags(a.Msg.Header), dns.RCodeName(a.Msg.RCode))
	for _, r := range dns.Records(a.Msg.Answers) {
		if r.Data == "127.0.0.1" {
			fmt.Println(r.Name, r.TTL, r.Type, r.Data)
		}
	}
	// Output:
	// hosts [qr aa] NOERROR
	// localhost. 0 A 127.0.0.1
}

func ExampleHostsFile() {
	addrs := dns.HostsFile("localhost")
	fmt.Println(slices.Contains(addrs, netip.MustParseAddr("127.0.0.1")), slices.Contains(addrs, netip.IPv6Loopback()))
	// Output: true true
}

func ExampleFlags() {
	h := dnsmessage.Header{Response: true, RecursionDesired: true, RecursionAvailable: true, AuthenticData: true}
	fmt.Println(dns.Flags(h))
	// Output: [qr rd ra ad]
}

func ExampleRCodeName() {
	fmt.Println(dns.RCodeName(dnsmessage.RCodeSuccess), dns.RCodeName(dnsmessage.RCodeNameError), dns.RCodeName(9))
	// Output: NOERROR NXDOMAIN RCODE9
}

func ExampleLookup() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := dns.Lookup(ctx, "localhost", "ip4")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addrs[0])
	// Output: 127.0.0.1
}

func ExampleReverse() {
	names, err := dns.Reverse(context.Background(), netip.MustParseAddr("1.1.1.1"))
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		fmt.Println("no PTR record")
		return
	}
	if err != nil && len(names) == 0 {
		log.Fatal(err)
	}
	fmt.Println(names) // [one.one.one.one.]
}

func ExampleReverseName() {
	fmt.Println(dns.ReverseName(netip.MustParseAddr("192.0.2.10")))
	fmt.Println(dns.ReverseName(netip.MustParseAddr("2001:db8::1")))
	fmt.Println(dns.ReverseName(netip.MustParseAddr("::ffff:192.0.2.10")))
	// Output:
	// 10.2.0.192.in-addr.arpa.
	// 1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
	// 10.2.0.192.in-addr.arpa.
}

func ExampleNormalizeName() {
	for _, s := range []string{"Example.com", "_sip._tcp.example.com.", "bad..name", "münchen.de", "xn--mnchen-3ya.de"} {
		n, err := dns.NormalizeName(s)
		if err != nil {
			fmt.Println("refused:", s)
			continue
		}
		fmt.Println(n)
	}
	// Output:
	// Example.com.
	// _sip._tcp.example.com.
	// refused: bad..name
	// refused: münchen.de
	// xn--mnchen-3ya.de.
}

func ExampleParseServer() {
	for _, s := range []string{"1.1.1.1", "1.1.1.1:5353", "[::1]:5353", "::1", "dns.google"} {
		host, port, err := dns.ParseServer(s)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(host, port)
	}
	// Output:
	// 1.1.1.1 53
	// 1.1.1.1 5353
	// ::1 5353
	// ::1 53
	// dns.google 53
}

func ExampleShortError() {
	err := &net.OpError{
		Op:     "read",
		Net:    "udp",
		Source: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 54966},
		Addr:   &net.UDPAddr{IP: net.IPv4(192, 0, 2, 55), Port: 53},
		Err:    os.NewSyscallError("read", syscall.ECONNREFUSED),
	}
	fmt.Println(err)
	fmt.Println(dns.ShortError(err))
	// Output:
	// read udp 192.168.1.5:54966->192.0.2.55:53: read: connection refused
	// connection refused
}

func ExampleSystemServers() {
	servers, err := dns.SystemServers(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range servers {
		fmt.Println(s) // 192.168.1.1:53 ...
	}
}

func ExampleType() {
	for _, t := range []dns.Type{dnsmessage.TypeSRV, dns.TypeCAA} {
		fmt.Println(dns.TypeName(t), uint16(t))
	}
	// Output:
	// SRV 33
	// CAA 257
}

func ExampleParseType() {
	var codes []uint16
	for _, s := range dns.Types {
		t, err := dns.ParseType(s)
		if err != nil {
			log.Fatal(err)
		}
		codes = append(codes, uint16(t))
	}
	fmt.Println(codes)
	_, err := dns.ParseType("WHAT")
	fmt.Println(err)
	// Output:
	// [1 28 5 15 2 16 6 33 12 257]
	// unsupported record type "WHAT" (supported: A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR, CAA)
}

func ExampleTypeName() {
	fmt.Println(dns.TypeName(dnsmessage.TypeAAAA), dns.TypeName(dnsmessage.TypeTXT), dns.TypeName(65))
	// Output: AAAA TXT TYPE65
}

func ExampleRecord() {
	r := dns.RecordOf(dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 3600},
		Body:   &dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "-all"}},
	})
	fmt.Printf("%s %d %s %q %q\n", r.Name, r.TTL, r.Type, r.Data, r.Strings)
	// Output: example.com. 3600 TXT "v=spf1 -all" ["v=spf1 " "-all"]
}

func ExampleRecordOf() {
	r := dns.RecordOf(dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("mail.example.com.")},
	})
	fmt.Println(r.Name, r.TTL, r.Type, r.Data)
	// Output: example.com. 300 MX 10 mail.example.com.
}

func ExampleRecords() {
	name := dnsmessage.MustNewName("example.com.")
	section := []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}},
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}},
		{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232}, Body: &dnsmessage.OPTResource{}}, // left out
	}
	for _, r := range dns.Records(section) {
		fmt.Println(r.Name, r.TTL, r.Type, r.Data)
	}
	// Output:
	// example.com. 60 A 192.0.2.1
	// example.com. 60 AAAA 2001:db8::1
}

func ExampleResolver() {
	// Send the lookups from one of this machine's addresses (a VPN's, say).
	src := netip.MustParseAddr("10.8.0.2")
	r := &dns.Resolver{Source: func(dst netip.Addr) (netip.Addr, error) { return src, nil }}
	addrs, err := r.Lookup(context.Background(), "intranet.example", "ip4")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addrs)
}

func ExampleResolver_Lookup() {
	var r dns.Resolver
	addrs, err := r.Lookup(context.Background(), "192.0.2.7", "") // an address is its own answer
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addrs)
	// Output: [192.0.2.7]
}

func ExampleResolver_Reverse() {
	var r dns.Resolver
	names, err := r.Reverse(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if err != nil && len(names) == 0 {
		log.Fatal(err)
	}
	fmt.Println(names) // [dns.google.]
}

// Three lookups of each address, a second apart, as shint's rdns command makes.
func ExampleReverser() {
	r := &dns.Reverser{Count: 3, OnResult: func(res dns.ReverseResult) { fmt.Println(res) }}
	results, err := r.Run(context.Background(), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(dns.SummarizeReverse(results))
}

func ExampleReverser_Lookup() {
	r := &dns.Reverser{Client: &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("9.9.9.9:53")}}}
	res := r.Lookup(context.Background(), netip.MustParseAddr("1.1.1.1"))
	fmt.Println(res.Server, res.Names, res.Err)
}

func ExampleReverser_Run() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := &dns.Reverser{Interval: 2 * time.Second, Timeout: time.Second} // Count 0: until ctx ends
	results, err := r.Run(ctx, netip.MustParseAddr("1.1.1.1"))
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		log.Fatal(err)
	}
	fmt.Println(dns.SummarizeReverse(results))
}

func ExampleReverseResult() {
	var r dns.Reverser
	res := r.Lookup(context.Background(), netip.MustParseAddr("192.0.2.123"))
	if res.Err != nil {
		fmt.Println(res.Query, "has no name:", res.Err)
		return
	}
	fmt.Println(res.Names, res.Took)
}

func ExampleReverseResult_String() {
	ok := dns.ReverseResult{Addr: netip.MustParseAddr("1.1.1.1"), Query: "1.1.1.1.in-addr.arpa.", Seq: 1, Names: []string{"one.one.one.one."}, Took: 12345 * time.Microsecond}
	bad := dns.ReverseResult{Addr: netip.MustParseAddr("192.0.2.1"), Query: "1.2.0.192.in-addr.arpa.", Seq: 1, Took: 3 * time.Millisecond, Err: errors.New("no PTR record")}
	fmt.Println(ok)
	fmt.Println(bad)
	// Output:
	// 1.1.1.1 (1.1.1.1.in-addr.arpa.) [one.one.one.one.] in 12.345ms
	// 192.0.2.1 (1.2.0.192.in-addr.arpa.) failed after 3.000ms: no PTR record
}

func ExampleReverseStats() {
	s := dns.SummarizeReverse([]dns.ReverseResult{
		{Names: []string{"a."}, Took: 10 * time.Millisecond},
		{Names: []string{"a."}, Took: 30 * time.Millisecond},
		{Err: errors.New("timeout")},
	})
	fmt.Println(s.Lookups, s.Resolved, s.Min, s.Avg, s.Max)
	// Output: 3 2 10ms 20ms 30ms
}

func ExampleSummarizeReverse() {
	r := &dns.Reverser{Count: 5, Interval: -1}
	results, err := r.Run(context.Background(), netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		log.Fatal(err)
	}
	s := dns.SummarizeReverse(results)
	fmt.Printf("%d of %d resolved, avg %s\n", s.Resolved, s.Lookups, s.Avg)
}

func ExampleReverseStats_String() {
	s := dns.SummarizeReverse([]dns.ReverseResult{{Names: []string{"a."}, Took: 10 * time.Millisecond}, {Err: errors.New("timeout")}})
	fmt.Println(s)
	// Output: 2 lookups, 1 resolved, 1 failed, time min/avg/max/stddev 10.000/10.000/10.000/0.000 ms
}

func ExampleSkipped() {
	c := &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}, Timeout: 500 * time.Millisecond}
	_, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	var none *dns.NoAnswerError
	if errors.As(err, &none) {
		for _, s := range none.Skipped {
			fmt.Println(s.Server)
		}
	}
	// Output: 127.0.0.1:9
}

func ExampleSkipped_String() {
	s := dns.Skipped{Server: netip.MustParseAddrPort("192.0.2.55:53"), Err: os.ErrDeadlineExceeded}
	fmt.Println(s)
	// Output: 192.0.2.55:53 (i/o timeout)
}

func ExampleNoAnswerError() {
	c := &dns.Client{Servers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.55:53")}, Timeout: time.Second}
	_, err := c.Query(context.Background(), "example.com", dnsmessage.TypeA)
	var none *dns.NoAnswerError
	if errors.As(err, &none) {
		fmt.Println(len(none.Skipped), "server(s) tried, none answered")
	}
}

func ExampleNoAnswerError_Error() {
	err := &dns.NoAnswerError{Skipped: []dns.Skipped{
		{Server: netip.MustParseAddrPort("192.0.2.55:53"), Err: os.ErrDeadlineExceeded},
		{Server: netip.MustParseAddrPort("192.0.2.56:53"), Err: syscall.ECONNREFUSED},
	}}
	fmt.Println(err)
	// Output: no DNS server answered: 192.0.2.55:53 (i/o timeout), 192.0.2.56:53 (connection refused)
}

func ExampleNoRecordsError() {
	a, _ := dns.HostsAnswer("router.lan.", dnsmessage.TypeMX, []netip.Addr{netip.MustParseAddr("192.168.1.1")})
	var none *dns.NoRecordsError
	fmt.Println(errors.As(a.Err(), &none), none.Alias)
	// Output: true false
}

func ExampleNoRecordsError_Error() {
	fmt.Println(&dns.NoRecordsError{Name: "www.example.com.", Type: dnsmessage.TypeAAAA, Alias: true})
	// Output: no AAAA records: www.example.com. is an alias (CNAME) whose target has none
}

func ExampleNoZoneError() {
	var c dns.Client
	_, err := c.FindZone(context.Background(), "host.invalid")
	var none *dns.NoZoneError
	if errors.As(err, &none) {
		fmt.Println("no zone above", none.Name)
	}
}

func ExampleNoZoneError_Error() {
	fmt.Println(&dns.NoZoneError{Name: "host.invalid"})
	// Output: no name servers found for host.invalid or any of its parent zones
}

func ExampleRCodeError() {
	server, stop := serve()
	defer stop()
	c := &dns.Client{Servers: []netip.AddrPort{server}}
	a, err := c.Query(context.Background(), "nowhere.example", dnsmessage.TypeA)
	if err != nil {
		log.Fatal(err)
	}
	var rc *dns.RCodeError
	if errors.As(a.Err(), &rc) {
		fmt.Println(dns.RCodeName(rc.RCode), rc.Name)
	}
	// Output: NXDOMAIN nowhere.example.
}

func ExampleRCodeError_Error() {
	fmt.Println(&dns.RCodeError{RCode: dnsmessage.RCodeServerFailure, Name: "example.com."})
	fmt.Println(&dns.RCodeError{RCode: dnsmessage.RCodeNotImplemented, Name: "example.com."})
	// Output:
	// the server failed to answer (SERVFAIL)
	// the server answered with NOTIMP
}
