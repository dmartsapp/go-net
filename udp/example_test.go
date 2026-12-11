package udp_test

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

	"github.com/dmartsapp/go-net/udp"
)

// A DNS question for the root's NS records, as a UDP probe: port 53 answers
// it, so the port shows as open, with the answer.
func Example() {
	q, err := udp.ParseHex("00 00 01 00 00 01 00 00 00 00 00 00 00 00 02 00 01")
	if err != nil {
		log.Fatal(err)
	}
	p := &udp.Prober{Payload: q, Count: 3, Timeout: 2 * time.Second, OnResult: func(r udp.Result) { fmt.Println(r) }}
	results, err := p.Run(context.Background(), netip.MustParseAddrPort("1.1.1.1:53"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(udp.Summarize(results))
}

func ExampleParseHex() {
	for _, s := range []string{"00010203ff", "00 01 02 03 FF", "00:01:02:03:ff"} {
		b, err := udp.ParseHex(s)
		fmt.Printf("%v %v\n", b, err)
	}
	_, err := udp.ParseHex("0x01")
	fmt.Println(err != nil)
	// Output:
	// [0 1 2 3 255] <nil>
	// [0 1 2 3 255] <nil>
	// [0 1 2 3 255] <nil>
	// true
}

func ExampleProber() {
	// 32 bytes of filler, five probes 200ms apart, each waiting a second.
	p := &udp.Prober{Size: 32, Count: 5, Interval: 200 * time.Millisecond, Timeout: time.Second}
	results, err := p.Run(context.Background(), netip.MustParseAddrPort("192.0.2.10:161"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(udp.Summarize(results))
}

func ExampleProber_Probe() {
	// An echo server on this machine.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()

	p := &udp.Prober{Payload: []byte("hello"), Timeout: 2 * time.Second}
	r := p.Probe(context.Background(), netip.MustParseAddrPort(pc.LocalAddr().String()))
	fmt.Println(r.State, string(r.Reply), r.Sent)
	// Output: open hello 5
}

func ExampleProber_Run() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	p := &udp.Prober{OnResult: func(r udp.Result) { fmt.Println(r) }} // until Ctrl+C
	results, err := p.Run(ctx, netip.MustParseAddrPort("192.0.2.10:514"))
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
	fmt.Println(udp.Summarize(results))
}

func ExampleResult() {
	var p udp.Prober // an empty datagram
	r := p.Probe(context.Background(), netip.MustParseAddrPort("192.0.2.10:123"))
	switch r.State {
	case udp.Open:
		fmt.Printf("answered %d bytes in %s\n", len(r.Reply), r.Took)
	case udp.Closed:
		fmt.Println("port unreachable: nothing listens")
	case udp.OpenFiltered:
		fmt.Println("no answer: open and silent, or filtered")
	case udp.Failed:
		fmt.Println(r.Err)
	}
}

func ExampleResult_String() {
	r := udp.Result{Addr: netip.MustParseAddrPort("192.0.2.10:53"), Seq: 1, State: udp.Open, Sent: 17, Reply: make([]byte, 40), Took: 12345 * time.Microsecond}
	fmt.Println(r)
	// Output:
	// 192.0.2.10:53 open: 17 bytes sent, 40 received in 12.345ms
}

func ExampleState() {
	for _, s := range []udp.State{udp.Open, udp.Closed, udp.OpenFiltered, udp.Failed} {
		fmt.Println(s)
	}
	// Output:
	// open
	// closed
	// open|filtered
	// failed
}

func ExampleState_String() {
	fmt.Printf("port 161: %s\n", udp.OpenFiltered)
	// Output:
	// port 161: open|filtered
}

func ExampleStats() {
	s := udp.Summarize([]udp.Result{
		{State: udp.Open, Took: 10 * time.Millisecond},
		{State: udp.Open, Took: 30 * time.Millisecond},
		{State: udp.OpenFiltered},
		{State: udp.Closed},
	})
	fmt.Println(s.Probes, s.Open, s.Closed, s.OpenFiltered, s.Failed, s.Avg)
	// Output: 4 2 1 1 0 20ms
}

func ExampleSummarize() {
	p := &udp.Prober{Count: 4}
	results, err := p.Run(context.Background(), netip.MustParseAddrPort("192.0.2.10:53"))
	if err != nil {
		log.Fatal(err)
	}
	s := udp.Summarize(results)
	fmt.Println(s.Open, "of", s.Probes, "answered")
}

func ExampleStats_String() {
	s := udp.Summarize([]udp.Result{{State: udp.Open, Took: 10 * time.Millisecond}, {State: udp.OpenFiltered}})
	fmt.Println(s)
	// Output:
	// 2 probes, 1 open, 0 closed, 1 open|filtered, 0 failed, reply min/avg/max/stddev 10.000/10.000/10.000/0.000 ms
}
