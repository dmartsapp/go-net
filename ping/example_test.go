package ping_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/dmartsapp/go-net/ping"
)

// Ping a host four times, printing each reply as it comes, then the
// statistics, also after Ctrl+C.
func Example() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
	addrs, err := net.DefaultResolver.LookupNetIP(lookup, "ip", "example.com") // or go-net's dns.Lookup
	cancel()
	if err != nil {
		fmt.Println(err)
		return
	}

	p := &ping.Pinger{
		Count:   4,
		Timeout: 2 * time.Second,
		Size:    56,
		OnReply: func(r ping.Reply) { fmt.Println(r) },
	}
	replies, err := p.Run(ctx, addrs...)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Println(err)
		return
	}
	fmt.Println(ping.Summarize(replies))
}

// Tell the outcomes of requests apart.
func ExampleReply() {
	var r ping.Reply // from Run or OnReply
	var icmpErr *ping.ICMPError
	var sockErr *ping.SocketError
	switch {
	case r.Err == nil:
		fmt.Println("reply in", r.RTT)
	case errors.Is(r.Err, ping.ErrNoReply):
		fmt.Println("nothing came back")
	case errors.As(r.Err, &icmpErr) && icmpErr.TimeExceeded():
		fmt.Println("out of hops at", icmpErr.From)
	case errors.As(r.Err, &icmpErr):
		fmt.Println(icmpErr.From, "said:", icmpErr)
	case errors.As(r.Err, &sockErr):
		fmt.Println("cannot ping from here:", sockErr)
	default:
		fmt.Println("not sent:", r.Err)
	}
}
