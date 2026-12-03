// Command tcpcheck is a small port check built on the tcp package (what shint's
// telnet command does), to show its use and to try it on a system:
//
//	go run ./examples/tcpcheck -c 3 example.com 443
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/dmartsapp/go-net/v3/dns"
	"github.com/dmartsapp/go-net/v3/source"
	"github.com/dmartsapp/go-net/v3/tcp"
)

func main() {
	count := flag.Int("c", 1, "checks of each address")
	interval := flag.Duration("i", time.Second, "time between checks")
	timeout := flag.Duration("W", 3*time.Second, "how long each check waits")
	from := flag.String("I", "", "connect from this interface or local address")
	only4 := flag.Bool("4", false, "IPv4 only")
	only6 := flag.Bool("6", false, "IPv6 only")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: tcpcheck [flags] host port")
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
		fmt.Fprintln(os.Stderr, "tcpcheck:", err)
		os.Exit(1)
	}

	c := &tcp.Checker{Timeout: *timeout}
	if *from != "" {
		p, err := source.Interface(*from)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tcpcheck: -I:", err)
			os.Exit(2)
		}
		c.Source = p.For
	}
	open, total := 0, 0
	for i := range *count {
		if i > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(*interval):
			}
		}
		for _, a := range addrs {
			if ctx.Err() != nil {
				break
			}
			r := c.Check(ctx, netip.AddrPortFrom(a, uint16(port)))
			fmt.Println(r)
			total++
			if r.Err == nil {
				open++
			}
		}
	}
	fmt.Printf("--- %d of %d checks open\n", open, total)
	if open < total || total == 0 {
		os.Exit(1)
	}
}
