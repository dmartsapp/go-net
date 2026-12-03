// Command ping is a small ping(8) built on the ping package, to show its use
// and to try it on a system:
//
//	go run ./examples/ping -c 4 example.com
//
// It runs until Ctrl+C without -c, and prints the statistics either way.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/v3/dns"
	"github.com/dmartsapp/go-net/v3/ping"
	"github.com/dmartsapp/go-net/v3/source"
)

func main() {
	count := flag.Int("c", 0, "requests to send to each address (0: until Ctrl+C)")
	interval := flag.Duration("i", time.Second, "time between requests")
	timeout := flag.Duration("W", 2*time.Second, "how long each request waits for its reply")
	size := flag.Int("s", 56, "payload bytes")
	hops := flag.Int("t", 0, "TTL / hop limit (0: the system's)")
	from := flag.String("I", "", "send from this interface or local address")
	only4 := flag.Bool("4", false, "IPv4 only")
	only6 := flag.Bool("6", false, "IPv6 only")
	raw := flag.Bool("raw", false, "use a raw socket (needs root on most systems)")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: ping [flags] host")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 || *only4 && *only6 {
		flag.Usage()
		os.Exit(2)
	}
	host := flag.Arg(0)

	network := "ip"
	if *only4 {
		network = "ip4"
	} else if *only6 {
		network = "ip6"
	}
	lookup, cancel := context.WithTimeout(context.Background(), *timeout)
	addrs, err := dns.Lookup(lookup, host, network)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ping:", err)
		os.Exit(1)
	}

	p := &ping.Pinger{
		Count:    *count,
		Interval: *interval,
		Timeout:  *timeout,
		Size:     *size,
		HopLimit: *hops,
		Raw:      *raw,
		OnReply:  func(r ping.Reply) { fmt.Println(r) },
	}
	if *from != "" {
		picker, err := source.Interface(*from)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ping: -I:", err)
			os.Exit(2)
		}
		p.Source = picker.For
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	list := make([]string, len(addrs))
	for i, a := range addrs {
		list[i] = a.String()
	}
	fmt.Printf("PING %s (%s): %d bytes of payload\n", host, strings.Join(list, ", "), *size)
	replies, err := p.Run(ctx, addrs...)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "ping:", err)
		os.Exit(2)
	}
	stats := ping.Summarize(replies)
	fmt.Printf("--- %s: %s\n", host, stats)
	if stats.Received < stats.Sent || stats.Sent == 0 {
		os.Exit(1)
	}
}
