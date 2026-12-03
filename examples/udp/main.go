// Command udp probes a UDP port, as shint's udp command does, built on
// go-net's udp, dns and iface modules:
//
//	go run ./udp -c 3 -hex "00 00 01 00 00 01 00 00 00 00 00 00 00 00 01 00 01" 1.1.1.1 53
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
	"github.com/dmartsapp/go-net/udp"
)

func main() {
	count := flag.Int("c", 1, "probes to each address (0: until Ctrl+C)")
	interval := flag.Duration("i", time.Second, "time between probes")
	timeout := flag.Duration("W", 3*time.Second, "how long each probe waits for a reply")
	size := flag.Int("s", 4, "filler bytes to send (without -d or -hex)")
	data := flag.String("d", "", "send this text")
	hexData := flag.String("hex", "", "send these bytes, as hex digits")
	from := flag.String("I", "", "send from this interface or local address")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: udp [flags] host port")
		flag.PrintDefaults()
	}
	flag.Parse()
	port, err := strconv.ParseUint(flag.Arg(1), 10, 16)
	if flag.NArg() != 2 || err != nil || port == 0 {
		flag.Usage()
		os.Exit(2)
	}
	p := &udp.Prober{Count: *count, Interval: *interval, Timeout: *timeout, Size: *size,
		OnResult: func(r udp.Result) { fmt.Println(r) }}
	switch {
	case *hexData != "":
		if p.Payload, err = udp.ParseHex(*hexData); err != nil {
			fmt.Fprintln(os.Stderr, "udp: -hex:", err)
			os.Exit(2)
		}
	case *data != "":
		p.Payload = []byte(*data)
	}
	if *from != "" {
		ifc, err := iface.Find(*from)
		if err != nil {
			fmt.Fprintln(os.Stderr, "udp: -I:", err)
			os.Exit(2)
		}
		p.Source = ifc.SourceFor
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	lookup, cancel := context.WithTimeout(ctx, *timeout)
	addrs, err := dns.Lookup(lookup, flag.Arg(0), "ip")
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "udp:", err)
		os.Exit(1)
	}
	dsts := make([]netip.AddrPort, len(addrs))
	for i, a := range addrs {
		dsts[i] = netip.AddrPortFrom(a, uint16(port))
	}
	results, err := p.Run(ctx, dsts...)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "udp:", err)
		os.Exit(2)
	}
	stats := udp.Summarize(results)
	fmt.Printf("--- %s port %d: %s\n", flag.Arg(0), port, stats)
	if stats.Closed > 0 || stats.Failed > 0 || stats.Probes == 0 {
		os.Exit(1)
	}
}
