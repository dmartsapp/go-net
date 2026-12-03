// Command telnet checks whether a TCP port accepts connections, as shint's
// telnet command does, built on go-net's telnet, dns and iface modules:
//
//	go run ./telnet -c 3 example.com 443
//
// It runs until Ctrl+C with -c 0, and prints the statistics either way.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/dmartsapp/go-net/dns"
	"github.com/dmartsapp/go-net/iface"
	"github.com/dmartsapp/go-net/telnet"
)

func main() {
	count := flag.Int("c", 1, "attempts to each address (0: until Ctrl+C)")
	interval := flag.Duration("i", time.Second, "time between attempts")
	timeout := flag.Duration("W", 3*time.Second, "how long each attempt waits")
	from := flag.String("I", "", "connect from this interface or local address")
	only4 := flag.Bool("4", false, "IPv4 only")
	only6 := flag.Bool("6", false, "IPv6 only")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: telnet [flags] host port")
		flag.PrintDefaults()
	}
	flag.Parse()
	port, err := strconv.ParseUint(flag.Arg(1), 10, 16)
	if flag.NArg() != 2 || err != nil || port == 0 || *only4 && *only6 {
		flag.Usage()
		os.Exit(2)
	}
	network := "ip"
	if *only4 {
		network = "ip4"
	} else if *only6 {
		network = "ip6"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	lookup, cancel := context.WithTimeout(ctx, *timeout)
	addrs, err := dns.Lookup(lookup, flag.Arg(0), network)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "telnet:", err)
		os.Exit(1)
	}
	dsts := make([]netip.AddrPort, len(addrs))
	for i, a := range addrs {
		dsts[i] = netip.AddrPortFrom(a, uint16(port))
	}

	c := &telnet.Checker{
		Count:    *count,
		Interval: *interval,
		Timeout:  *timeout,
		OnResult: func(r telnet.Result) { fmt.Println(r) },
	}
	if *from != "" {
		ifc, err := iface.Find(*from)
		if err != nil {
			fmt.Fprintln(os.Stderr, "telnet: -I:", err)
			os.Exit(2)
		}
		c.Source = ifc.SourceFor
	}
	results, err := c.Run(ctx, dsts...)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "telnet:", err)
		os.Exit(2)
	}
	stats := telnet.Summarize(results)
	fmt.Printf("--- %s port %d: %s\n", flag.Arg(0), port, stats)
	if stats.Failed() > 0 || stats.Attempts == 0 {
		os.Exit(1)
	}
}
