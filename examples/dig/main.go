// Command dig is a small dig built on the dns package, to show its use and to
// try it on a system:
//
//	go run ./examples/dig example.com MX @1.1.1.1
//	go run ./examples/dig -x 1.1.1.1      # reverse, through the system's resolver
//	go run ./examples/dig -zone www.example.com
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dmartsapp/go-net/v3/dns"
	"github.com/dmartsapp/go-net/v3/source"
)

func main() {
	reverse := flag.Bool("x", false, "reverse lookup of an address, through the system's resolver")
	zone := flag.Bool("zone", false, "find the zone the name belongs to and its name servers")
	tcp := flag.Bool("tcp", false, "ask over TCP only")
	norec := flag.Bool("norec", false, "clear the recursion-desired bit")
	timeout := flag.Duration("W", 3*time.Second, "how long each server gets")
	from := flag.String("I", "", "send from this interface or local address")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: dig [flags] name [type] [@server]   |   dig -x address   |   dig -zone name")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	var pick func(netip.Addr) (netip.Addr, error)
	if *from != "" {
		p, err := source.Interface(*from)
		if err != nil {
			fail(err)
		}
		pick = p.For
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4**timeout)
	defer cancel()

	if *reverse {
		addr, err := netip.ParseAddr(flag.Arg(0))
		if err != nil {
			fail(err)
		}
		names, err := (&dns.Resolver{Source: pick}).Reverse(ctx, addr)
		fmt.Printf("%s (%s): %s\n", addr, dns.ReverseName(addr), strings.Join(names, " "))
		if err != nil {
			fail(err)
		}
		return
	}

	name, qtype := flag.Arg(0), dnsmessage.TypeA
	c := &dns.Client{Timeout: *timeout, TCP: *tcp, NoRecurse: *norec, Source: pick}
	for _, arg := range flag.Args()[1:] {
		if server, ok := strings.CutPrefix(arg, "@"); ok {
			host, port, err := dns.ParseServer(server)
			if err != nil {
				fail(err)
			}
			addrs, err := dns.Lookup(ctx, host, "ip")
			if err != nil {
				fail(err)
			}
			for _, a := range addrs {
				c.Servers = append(c.Servers, netip.AddrPortFrom(a, port))
			}
			continue
		}
		t, err := dns.ParseType(arg)
		if err != nil {
			fail(err)
		}
		qtype = t
	}

	if *zone {
		z, err := c.FindZone(ctx, name)
		if err != nil {
			fail(err)
		}
		if z == nil {
			fmt.Println(name, "has no zone of its own to look for")
			return
		}
		fmt.Printf("zone %s, name servers %s\n", z.Name, strings.Join(z.Nameservers, " "))
		return
	}

	a, err := c.Query(ctx, name, qtype)
	if err != nil {
		fail(err)
	}
	for _, s := range a.Skipped {
		fmt.Println(";; skipped", s)
	}
	fmt.Printf(";; %s from %s over %s in %.3fms, flags: %s\n", dns.RCodeName(a.Msg.RCode), a.Server, a.Transport,
		float64(a.Took)/float64(time.Millisecond), strings.Join(dns.Flags(a.Msg.Header), " "))
	for _, section := range []struct {
		label string
		rrs   []dnsmessage.Resource
	}{{"ANSWER", a.Msg.Answers}, {"AUTHORITY", a.Msg.Authorities}} {
		for _, r := range dns.Records(section.rrs) {
			fmt.Printf("%-9s %s\t%d\t%s\t%s\n", section.label, r.Name, r.TTL, r.Type, r.Data)
		}
	}
	if err := a.Err(); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "dig:", err)
	os.Exit(1)
}
