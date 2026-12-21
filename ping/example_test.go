package ping_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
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

func ExamplePinger() {
	// Five requests of 56 bytes, half a second apart, each waiting up to 2 s;
	// from the address the system picks.
	p := &ping.Pinger{Count: 5, Interval: 500 * time.Millisecond, Timeout: 2 * time.Second, Size: 56}
	replies, err := p.Run(context.Background(), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ping.Summarize(replies))
}

// Flood, as ping -f: each round as soon as the last is answered.
func ExamplePinger_flood() {
	p := &ping.Pinger{Count: 1000, Interval: -1}
	replies, err := p.Run(context.Background(), netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		log.Fatal(err)
	}
	s := ping.Summarize(replies)
	fmt.Printf("%d sent, %.1f%% lost, avg %s\n", s.Sent, s.Loss(), s.Avg)
}

func ExamplePinger_Run() {
	// Until Ctrl+C: Count 0 pings until the context ends, and Run still
	// returns what had finished, for the statistics.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	p := &ping.Pinger{OnReply: func(r ping.Reply) { fmt.Println(r) }}
	replies, err := p.Run(ctx, netip.MustParseAddr("192.168.1.1"))
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
	fmt.Println(ping.Summarize(replies))
}

func ExampleReply_String() {
	r := ping.Reply{Addr: netip.MustParseAddr("192.0.2.1"), Seq: 3, Size: 56, RTT: 12345 * time.Microsecond, TTL: 57, From: netip.MustParseAddr("192.0.2.1")}
	fmt.Println(r)
	r = ping.Reply{Addr: netip.MustParseAddr("192.0.2.1"), Seq: 4, Size: 56, Err: ping.ErrNoReply}
	fmt.Println(r)
	// Output:
	// 192.0.2.1 seq=3 bytes=56 ttl=57 time=12.345ms
	// 192.0.2.1 seq=4: no reply
}

func ExampleICMPError() {
	// Run's replies carry what routers said.
	p := &ping.Pinger{Count: 1, HopLimit: 3}
	replies, err := p.Run(context.Background(), netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		log.Fatal(err)
	}
	var e *ping.ICMPError
	if errors.As(replies[0].Err, &e) {
		fmt.Println("type", e.Type, "code", e.Code, "from", e.From, "IPv6:", e.IPv6)
	}
}

func ExampleICMPError_Error() {
	e := &ping.ICMPError{Type: 3, Code: 1, From: netip.MustParseAddr("192.0.2.254")}
	fmt.Println(e)
	// Output:
	// destination unreachable: host unreachable from 192.0.2.254
}

func ExampleICMPError_TimeExceeded() {
	// A traceroute's hop: each TTL a step further.
	for ttl := 1; ttl <= 5; ttl++ {
		p := &ping.Pinger{Count: 1, HopLimit: ttl, Timeout: time.Second}
		replies, err := p.Run(context.Background(), netip.MustParseAddr("1.1.1.1"))
		if err != nil {
			log.Fatal(err)
		}
		var e *ping.ICMPError
		switch r := replies[0]; {
		case r.Err == nil:
			fmt.Println(ttl, r.From, "(there)")
			return
		case errors.As(r.Err, &e) && e.TimeExceeded():
			fmt.Println(ttl, e.From, r.RTT)
		default:
			fmt.Println(ttl, "*")
		}
	}
}

func ExampleICMPError_TooBig() {
	// The largest payload that fits the path: too big comes back with the MTU.
	p := &ping.Pinger{Count: 1, Size: 8000}
	replies, err := p.Run(context.Background(), netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		log.Fatal(err)
	}
	var e *ping.ICMPError
	if errors.As(replies[0].Err, &e) && e.TooBig() {
		fmt.Println("path MTU", e.MTU)
	}
}

func ExampleICMPError_Unreachable() {
	e := &ping.ICMPError{Type: 3, Code: 1, From: netip.MustParseAddr("192.0.2.254")} // host unreachable
	fmt.Println(e.Unreachable(), e.TimeExceeded(), e.TooBig())
	// Output: true false false
}

func ExampleSocketError() {
	p := &ping.Pinger{Count: 1, Raw: true} // raw sockets: root only, most places
	replies, err := p.Run(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		log.Fatal(err)
	}
	var e *ping.SocketError
	if errors.As(replies[0].Err, &e) {
		fmt.Println(e.Family, "datagram:", e.Err, "raw:", e.RawErr)
	}
}

func ExampleSocketError_Error() {
	e := &ping.SocketError{Family: "IPv4", RawErr: syscall.EACCES}
	fmt.Println(e) // the error's own text, in the system's words
	// Output:
	// cannot open an ICMP socket for IPv4: permission denied
}

func ExampleSocketError_Unwrap() {
	e := &ping.SocketError{Family: "IPv6", Err: syscall.EACCES, RawErr: syscall.EPERM}
	fmt.Println(errors.Is(e, syscall.EACCES), errors.Is(e, syscall.EPERM))
	// Output: true true
}

func ExampleStats() {
	replies := []ping.Reply{
		{RTT: 10 * time.Millisecond}, {RTT: 20 * time.Millisecond}, {Err: ping.ErrNoReply}, {RTT: 30 * time.Millisecond},
	}
	s := ping.Summarize(replies)
	fmt.Println(s.Sent, s.Received, s.Min, s.Avg, s.Max)
	// Output: 4 3 10ms 20ms 30ms
}

func ExampleSummarize() {
	p := &ping.Pinger{Count: 4}
	replies, err := p.Run(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		log.Fatal(err)
	}
	s := ping.Summarize(replies)
	fmt.Println(s.Sent, s.Received)
}

func ExampleStats_Loss() {
	s := ping.Summarize([]ping.Reply{{RTT: time.Millisecond}, {Err: ping.ErrNoReply}, {Err: ping.ErrNoReply}, {RTT: time.Millisecond}})
	fmt.Printf("%.0f%% loss\n", s.Loss())
	// Output: 50% loss
}

func ExampleStats_Lost() {
	s := ping.Summarize([]ping.Reply{{RTT: time.Millisecond}, {Err: ping.ErrNoReply}})
	fmt.Println(s.Lost())
	// Output: 1
}

func ExampleStats_String() {
	s := ping.Summarize([]ping.Reply{{RTT: 10 * time.Millisecond}, {RTT: 30 * time.Millisecond}, {Err: ping.ErrNoReply}})
	fmt.Println(s)
	// Output:
	// 3 sent, 2 received, 33.33% loss, rtt min/avg/max/stddev 10.000/20.000/30.000/10.000 ms
}
