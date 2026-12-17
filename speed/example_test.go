package speed_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/dmartsapp/go-net/speed"
)

// loopbackServer starts a Server on a free loopback port, as the far
// machine would, and returns its address. The port is free for UDP too: a
// UDP test binds the server's own port, and Windows keeps ranges of ports
// from UDP that TCP may still be given.
func loopbackServer(ctx context.Context, s *speed.Server) netip.AddrPort {
	var ln net.Listener
	for ln == nil {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			log.Fatal(err)
		}
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: l.Addr().(*net.TCPAddr).Port})
		if err != nil {
			_ = l.Close() // taken for UDP: try another
			continue
		}
		_ = u.Close()
		ln = l
	}
	go func() {
		if err := s.Serve(ctx, ln); err != nil {
			log.Print(err)
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// A server and a client on one machine, over loopback: the client uploads
// for a second, and the server counts what arrived. Between two machines,
// the server runs on one (go-net's Serve, or shint listen speed) and the
// client on the other.
func Example() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := loopbackServer(ctx, &speed.Server{})

	c := &speed.Client{Duration: time.Second, Interval: 500 * time.Millisecond}
	res, err := c.Run(ctx, addr)
	if err != nil {
		log.Fatal(err)
	}
	up := res.Upload
	fmt.Println("intervals:", len(up.Intervals))
	fmt.Println("every byte sent arrived:", up.SentBytes == up.Sum.Bytes)
	fmt.Println("faster than 100 Mbit/s:", up.Sum.BitsPerSecond() > 100e6)
	// Output:
	// intervals: 2
	// every byte sent arrived: true
	// faster than 100 Mbit/s: true
}

// Run with every option: two TCP streams each way at once, the first half
// second left out of the totals while TCP ramps up, intervals printed as they
// come.
func ExampleClient_Run() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := loopbackServer(ctx, &speed.Server{})

	n := map[speed.Direction]int{}
	c := &speed.Client{
		Direction:  speed.Both,
		Streams:    2,
		Duration:   time.Second,
		Interval:   250 * time.Millisecond,
		Omit:       500 * time.Millisecond,
		OnInterval: func(i speed.Interval) { n[i.Direction]++ }, // calls never overlap
	}
	res, err := c.Run(ctx, addr)
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range []*speed.Flow{res.Upload, res.Download} {
		fmt.Printf("%s: %d streams, %d intervals, %s counted\n", f.Direction, len(f.Streams), len(f.Intervals), f.Sum.Duration.Round(250*time.Millisecond))
	}
	// Output:
	// upload: 2 streams, 4 intervals, 500ms counted
	// download: 2 streams, 4 intervals, 500ms counted
}

// A UDP test needs a rate. The receiver counts what arrived of what was
// sent: loss, order and jitter.
func ExampleClient_Run_udp() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := loopbackServer(ctx, &speed.Server{})

	c := &speed.Client{UDP: true, Bitrate: 10_000_000, Duration: time.Second}
	res, err := c.Run(ctx, addr)
	if err != nil {
		log.Fatal(err)
	}
	up := res.Upload
	fmt.Println("datagrams sent:", up.SentPackets > 850 && up.SentPackets < 950) // 10 Mbit/s of 1400 bytes is 893 a second
	fmt.Println("arrived + lost = sent:", up.Sum.Packets+up.Sum.Lost == up.SentPackets)
	// Output:
	// datagrams sent: true
	// arrived + lost = sent: true
}

// A client asking for more than the server allows is refused, and told why.
// (Source, not used here, picks the address to connect from: go-net's iface
// module finds one for an interface.)
func ExampleClient() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := loopbackServer(ctx, &speed.Server{MaxDuration: 30 * time.Second})

	_, err := (&speed.Client{Duration: time.Minute}).Run(ctx, addr)
	fmt.Println(errors.Is(err, speed.ErrRefused))
	fmt.Println(err)
	// Output:
	// true
	// the server refused the test: a test may last at most 30s here, not 1m0s
}

// A server for the far machine: on port 5201, with its own limits, for three
// tests, a line for each.
func ExampleServer() {
	s := &speed.Server{
		MaxDuration: 30 * time.Second,
		MaxStreams:  8,
		MaxBitrate:  500_000_000,
		Count:       3,
		OnTest: func(r speed.Report) {
			if r.Err != nil {
				fmt.Println(r.Client, r.Err)
				return
			}
			if f := r.Result.Upload; f != nil {
				fmt.Printf("%s sent %.1f Mbit/s\n", r.Client, f.Sum.BitsPerSecond()/1e6)
			}
		},
	}
	ln, err := net.Listen("tcp", ":5201") //nolint:gosec // G102: a speed test server is for other machines to reach
	if err != nil {
		log.Fatal(err)
	}
	if err := s.Serve(context.Background(), ln); err != nil {
		log.Fatal(err)
	}
}

// Serve until Count tests have run: here one, which it reports.
func ExampleServer_Serve() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	addr := netip.MustParseAddrPort(ln.Addr().String())
	reports := make(chan speed.Report, 1)
	done := make(chan error)
	go func() {
		done <- (&speed.Server{Count: 1, OnTest: func(r speed.Report) { reports <- r }}).Serve(context.Background(), ln)
	}()

	if _, err := (&speed.Client{Direction: speed.Download, Duration: 500 * time.Millisecond}).Run(context.Background(), addr); err != nil {
		log.Fatal(err)
	}
	r := <-reports
	fmt.Println("the client's count came back:", r.Result.Download != nil && r.Result.Download.Sum.Bytes > 0)
	fmt.Println("Serve returned:", <-done)
	// Output:
	// the client's count came back: true
	// Serve returned: <nil>
}

func ExampleReport() {
	r := speed.Report{
		Client: netip.MustParseAddrPort("192.0.2.7:51000"),
		Err:    fmt.Errorf("%w: another test is running: try again when it ends", speed.ErrRefused),
	}
	if errors.Is(r.Err, speed.ErrRefused) {
		fmt.Println("refused", r.Client.Addr(), "-", r.Err)
	}
	// Output:
	// refused 192.0.2.7 - the server refused the test: another test is running: try again when it ends
}

func ExampleDirection() {
	for _, d := range []speed.Direction{speed.Upload, speed.Download, speed.Both} {
		fmt.Println(d)
	}
	// Output:
	// upload
	// download
	// both
}

func ExampleDirection_String() {
	fmt.Printf("%s %v %d\n", speed.Download, speed.Both, speed.Upload)
	// Output:
	// download both 0
}

func ExampleCount() {
	c := speed.Count{Duration: 2 * time.Second, Bytes: 250_000_000}
	fmt.Printf("%.0f Mbit/s\n", c.BitsPerSecond()/1e6)
	// Output:
	// 1000 Mbit/s
}

func ExampleCount_BitsPerSecond() {
	fmt.Println(speed.Count{Duration: time.Second, Bytes: 125}.BitsPerSecond())
	fmt.Println(speed.Count{Bytes: 125}.BitsPerSecond()) // no duration: 0
	// Output:
	// 1000
	// 0
}

func ExampleCount_LossPercent() {
	c := speed.Count{Packets: 990, Lost: 10}
	fmt.Printf("%.1f%%\n", c.LossPercent())
	// Output:
	// 1.0%
}

func ExampleInterval() {
	i := speed.Interval{Direction: speed.Upload, Index: 2, Start: 2 * time.Second, End: 3 * time.Second,
		Sum: speed.Count{Duration: time.Second, Bytes: 12_500_000}}
	fmt.Printf("#%d: %.0f Mbit/s\n", i.Index, i.Sum.BitsPerSecond()/1e6)
	// Output:
	// #2: 100 Mbit/s
}

func ExampleInterval_String() {
	tcp := speed.Interval{Direction: speed.Download, Start: 0, End: time.Second,
		Sum: speed.Count{Duration: time.Second, Bytes: 1_250_000}}
	udp := speed.Interval{Direction: speed.Upload, Start: time.Second, End: 2 * time.Second, Omitted: true,
		Sum: speed.Count{Duration: time.Second, Bytes: 140_000, Packets: 99, Lost: 1, Jitter: 120 * time.Microsecond}}
	fmt.Println(tcp)
	fmt.Println(udp)
	// Output:
	// download   0.00-  1.00s 1250000 bytes 10.0 Mbit/s
	// upload   1.00-  2.00s 140000 bytes 1.1 Mbit/s lost 1/100 (1.00%) jitter 120µs (omitted)
}

func ExampleFlow() {
	f := speed.Flow{Direction: speed.Upload, SentPackets: 1000,
		Sum: speed.Count{Duration: 10 * time.Second, Bytes: 1_386_000, Packets: 990, Lost: 10}}
	fmt.Printf("%s: %d of %d datagrams arrived, %.1f%% lost\n", f.Direction, f.Sum.Packets, f.SentPackets, f.Sum.LossPercent())
	// Output:
	// upload: 990 of 1000 datagrams arrived, 1.0% lost
}

func ExampleResult() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := loopbackServer(ctx, &speed.Server{})

	res, err := (&speed.Client{Direction: speed.Download, Duration: 500 * time.Millisecond}).Run(ctx, addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.Direction, res.Streams, res.Duration, res.BlockSize, res.Upload == nil, res.Download != nil)
	// Output:
	// download 1 500ms 131072 true true
}
