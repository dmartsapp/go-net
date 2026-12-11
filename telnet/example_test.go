package telnet_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"time"

	"github.com/dmartsapp/go-net/telnet"
)

// Is anything listening? Three attempts to a web server's ports, a second
// apart, then the summary.
func Example() {
	c := &telnet.Checker{Count: 3, OnResult: func(r telnet.Result) { fmt.Println(r) }}
	results, err := c.Run(context.Background(),
		netip.MustParseAddrPort("93.184.215.14:80"),
		netip.MustParseAddrPort("93.184.215.14:443"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(telnet.Summarize(results))
}

func ExampleChecker() {
	// Fast and gentle: 2-second attempts, at most 50 waiting at once.
	c := &telnet.Checker{Count: 1, Timeout: 2 * time.Second, MaxInFlight: 50, Interval: -1}
	var dsts []netip.AddrPort
	for port := uint16(1); port <= 1024; port++ {
		dsts = append(dsts, netip.AddrPortFrom(netip.MustParseAddr("192.168.1.1"), port))
	}
	results, err := c.Run(context.Background(), dsts...)
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range results {
		if r.State() == telnet.Open {
			fmt.Println(r.Addr.Port(), "open")
		}
	}
}

// Attempts one at a time, each a second after the last ended, with up to
// 500ms more at random: easy on a server, and not on a beat.
func ExampleChecker_fromEnd() {
	c := &telnet.Checker{Count: 10, FromEnd: true, Jitter: 500 * time.Millisecond}
	results, err := c.Run(context.Background(), netip.MustParseAddrPort("192.0.2.10:22"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(telnet.Summarize(results))
}

func ExampleChecker_Check() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	open := netip.MustParseAddrPort(ln.Addr().String())
	var c telnet.Checker // the zero value is ready to use
	fmt.Println(c.Check(context.Background(), open).State())

	_ = ln.Close() // nothing listens there now
	fmt.Println(c.Check(context.Background(), open).State())
	// Output:
	// open
	// closed
}

func ExampleChecker_Run() {
	// Until Ctrl+C, then the summary of what finished.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c := &telnet.Checker{OnResult: func(r telnet.Result) { fmt.Println(r) }}
	results, err := c.Run(ctx, netip.MustParseAddrPort("192.0.2.10:5432"))
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
	fmt.Println(telnet.Summarize(results))
}

func ExampleResult() {
	var c telnet.Checker
	r := c.Check(context.Background(), netip.MustParseAddrPort("192.0.2.10:443"))
	fmt.Println(r.Addr, r.Local, r.Took, r.Err)
}

func ExampleResult_State() {
	var c telnet.Checker
	r := c.Check(context.Background(), netip.MustParseAddrPort("192.0.2.10:3306"))
	switch r.State() {
	case telnet.Open:
		fmt.Println("listening")
	case telnet.Closed:
		fmt.Println("up, nothing on the port")
	case telnet.Filtered:
		fmt.Println("no answer: a firewall, or the host is down")
	case telnet.Unreachable:
		fmt.Println("no way there:", r.Err)
	default:
		fmt.Println("failed:", r.Err)
	}
}

func ExampleResult_String() {
	r := telnet.Result{Addr: netip.MustParseAddrPort("192.0.2.10:443"), Seq: 1, Took: 12345 * time.Microsecond}
	fmt.Println(r)
	// Output: 192.0.2.10:443 open in 12.345ms
}

func ExampleState() {
	for _, s := range []telnet.State{telnet.Open, telnet.Closed, telnet.Filtered, telnet.Unreachable, telnet.Failed} {
		fmt.Println(s)
	}
	// Output:
	// open
	// closed
	// filtered
	// unreachable
	// failed
}

func ExampleState_String() {
	fmt.Printf("port 22: %s\n", telnet.Filtered)
	// Output: port 22: filtered
}

func ExampleStats() {
	results := []telnet.Result{{Took: 10 * time.Millisecond}, {Took: 30 * time.Millisecond}, {Took: 5 * time.Second, Err: context.DeadlineExceeded}}
	s := telnet.Summarize(results)
	fmt.Println(s.Attempts, s.Open, s.Failed(), s.Min, s.Avg, s.Max)
	// Output: 3 2 1 10ms 20ms 30ms
}

func ExampleSummarize() {
	c := &telnet.Checker{Count: 5}
	results, err := c.Run(context.Background(), netip.MustParseAddrPort("192.0.2.10:443"))
	if err != nil {
		log.Fatal(err)
	}
	s := telnet.Summarize(results)
	fmt.Printf("%d of %d opened, average %s\n", s.Open, s.Attempts, s.Avg)
}

func ExampleStats_Failed() {
	s := telnet.Summarize([]telnet.Result{{Took: time.Millisecond}, {Err: context.DeadlineExceeded}})
	fmt.Println(s.Failed())
	// Output: 1
}

func ExampleStats_String() {
	s := telnet.Summarize([]telnet.Result{{Took: 10 * time.Millisecond}, {Took: 30 * time.Millisecond}, {Err: context.DeadlineExceeded}})
	fmt.Println(s)
	// Output: 3 attempts, 2 open, 1 failed, connect min/avg/max/stddev 10.000/20.000/30.000/10.000 ms
}
