package speed

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// listenTCPAndUDP listens on a loopback TCP port whose number is free for UDP
// too: a UDP test binds the server's own port, and Windows keeps ranges of
// ports from UDP that TCP may still be given (access forbidden, WSAEACCES).
func listenTCPAndUDP(t *testing.T) net.Listener {
	t.Helper()
	for try := 1; ; try++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ln.Addr().(*net.TCPAddr).Port})
		if err == nil {
			_ = u.Close()
			return ln
		}
		_ = ln.Close()
		if try == 20 {
			t.Fatalf("no loopback port free for both TCP and UDP in %d tries: %v", try, err)
		}
	}
}

// server starts a Server on a loopback port and returns its address and the
// reports it made; it stops when the test ends. An OnTest of the Server's own
// is called before the report is kept.
func server(t *testing.T, s *Server) (netip.AddrPort, func() []Report) {
	t.Helper()
	ln := listenTCPAndUDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var reports []Report
	own := s.OnTest
	s.OnTest = func(r Report) {
		if own != nil {
			own(r)
		}
		mu.Lock()
		reports = append(reports, r)
		mu.Unlock()
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return netip.MustParseAddrPort(ln.Addr().String()), func() []Report {
		mu.Lock()
		defer mu.Unlock()
		return append([]Report(nil), reports...)
	}
}

// waitReports waits for the server to have made n reports: it makes one
// just after the client has its numbers.
func waitReports(t *testing.T, reports func() []Report, n int) []Report {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(reports()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return reports()
}

func run(t *testing.T, c *Client, addr netip.AddrPort) (*Result, []Interval) {
	t.Helper()
	var mu sync.Mutex
	var ivs []Interval
	c.OnInterval = func(i Interval) { mu.Lock(); ivs = append(ivs, i); mu.Unlock() }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := c.Run(ctx, addr)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res, ivs
}

// checkFlow checks a flow's shape and that its numbers add up.
func checkFlow(t *testing.T, name string, f *Flow, streams int, udp bool) {
	t.Helper()
	if f == nil {
		t.Fatalf("%s: no flow", name)
	}
	if len(f.Streams) != streams {
		t.Errorf("%s: %d stream totals, want %d", name, len(f.Streams), streams)
	}
	if f.Sum.Bytes <= 0 || f.Sum.BitsPerSecond() <= 0 {
		t.Errorf("%s: nothing arrived: %+v", name, f.Sum)
	}
	var b int64
	for _, s := range f.Streams {
		b += s.Bytes
		if s.Bytes <= 0 {
			t.Errorf("%s: stream %d delivered nothing", name, s.Stream)
		}
	}
	if b != f.Sum.Bytes {
		t.Errorf("%s: streams add up to %d, the sum says %d", name, b, f.Sum.Bytes)
	}
	var iv int64
	for i, x := range f.Intervals {
		if x.Index != i || x.Direction != f.Direction || len(x.Streams) != streams {
			t.Errorf("%s: interval %d is %+v", name, i, x)
		}
		iv += x.Sum.Bytes
	}
	if iv != f.Sum.Bytes {
		t.Errorf("%s: intervals add up to %d bytes, the total is %d", name, iv, f.Sum.Bytes)
	}
	if f.SentBytes < f.Sum.Bytes {
		t.Errorf("%s: %d bytes arrived of %d sent", name, f.Sum.Bytes, f.SentBytes)
	}
	if !udp && f.SentBytes != f.Sum.Bytes {
		t.Errorf("%s: TCP delivered %d of %d bytes", name, f.Sum.Bytes, f.SentBytes)
	}
	if udp && f.Sum.Packets+f.Sum.Lost != f.SentPackets {
		t.Errorf("%s: %d arrived + %d lost != %d sent", name, f.Sum.Packets, f.Sum.Lost, f.SentPackets)
	}
}

func TestTCPUpload(t *testing.T) {
	addr, reports := server(t, &Server{})
	res, ivs := run(t, &Client{Duration: 1500 * time.Millisecond, Interval: 500 * time.Millisecond}, addr)
	checkFlow(t, "upload", res.Upload, 1, false)
	if res.Download != nil {
		t.Error("an upload test has a download flow")
	}
	if len(ivs) != 3 || len(res.Upload.Intervals) != 3 {
		t.Errorf("%d intervals reported, %d in the result, want 3 of 500ms in 1.5s", len(ivs), len(res.Upload.Intervals))
	}
	if r := waitReports(t, reports, 1); len(r) != 1 || r[0].Err != nil || r[0].Result == nil || r[0].Result.Upload == nil || r[0].Result.Upload.Sum != res.Upload.Sum {
		t.Errorf("the server's report: %+v", r)
	}
}

func TestTCPDownloadAndStreams(t *testing.T) {
	addr, reports := server(t, &Server{})
	res, ivs := run(t, &Client{Direction: Download, Streams: 3, Duration: time.Second}, addr)
	checkFlow(t, "download", res.Download, 3, false)
	if res.Upload != nil {
		t.Error("a download test has an upload flow")
	}
	if len(ivs) != 1 || ivs[0].Direction != Download {
		t.Errorf("intervals: %v", ivs)
	}
	r := waitReports(t, reports, 1)
	if len(r) != 1 || r[0].Result == nil || r[0].Result.Download == nil || r[0].Result.Download.Sum != res.Download.Sum {
		t.Errorf("the server should have the client's count: %+v", r)
	}
}

func TestTCPBoth(t *testing.T) {
	addr, _ := server(t, &Server{})
	res, ivs := run(t, &Client{Direction: Both, Streams: 2, Duration: time.Second, Interval: 250 * time.Millisecond}, addr)
	checkFlow(t, "upload", res.Upload, 2, false)
	checkFlow(t, "download", res.Download, 2, false)
	up, down := 0, 0
	for _, i := range ivs {
		if i.Direction == Upload {
			up++
		} else {
			down++
		}
	}
	if up != 4 || down != 4 {
		t.Errorf("%d upload and %d download intervals, want 4 each", up, down)
	}
}

func TestTCPRate(t *testing.T) {
	addr, _ := server(t, &Server{})
	res, _ := run(t, &Client{Duration: time.Second, Bitrate: 8_000_000, BlockSize: 10_000}, addr)
	// 8 Mbit/s for a second is a million bytes; allow for the first
	// block and the timer's grain.
	if got := res.Upload.Sum.Bytes; got < 800_000 || got > 1_100_000 {
		t.Errorf("paced to 8 Mbit/s, %d bytes arrived in a second", got)
	}
}

func TestOmit(t *testing.T) {
	addr, _ := server(t, &Server{})
	res, _ := run(t, &Client{Duration: time.Second, Interval: 250 * time.Millisecond, Omit: 500 * time.Millisecond}, addr)
	f := res.Upload
	var kept int64
	var omitted int
	for _, i := range f.Intervals {
		if i.Omitted {
			omitted++
		} else {
			kept += i.Sum.Bytes
		}
	}
	if omitted != 2 || kept != f.Sum.Bytes || f.Sum.Duration >= time.Second || f.Sum.Duration < 500*time.Millisecond {
		t.Errorf("omitted %d intervals, total %d of %d kept bytes over %s", omitted, f.Sum.Bytes, kept, f.Sum.Duration)
	}
}

func TestUDP(t *testing.T) {
	addr, _ := server(t, &Server{})
	for _, d := range []Direction{Upload, Download, Both} {
		t.Run(d.String(), func(t *testing.T) {
			res, _ := run(t, &Client{UDP: true, Direction: d, Streams: 2, Bitrate: 20_000_000, Duration: time.Second}, addr)
			for _, f := range []*Flow{res.Upload, res.Download} {
				if f == nil {
					continue
				}
				checkFlow(t, f.Direction.String(), f, 2, true)
				// 20 Mbit/s of 1400-byte datagrams for a second is about
				// 1786 of them; loopback loses next to none.
				if f.SentPackets < 1500 || f.SentPackets > 1900 {
					t.Errorf("%s: %d datagrams sent at 20 Mbit/s for a second", f.Direction, f.SentPackets)
				}
				if f.Sum.LossPercent() > 5 {
					t.Errorf("%s: %.1f%% lost on loopback", f.Direction, f.Sum.LossPercent())
				}
			}
			if (d == Upload || d == Both) != (res.Upload != nil) || (d == Download || d == Both) != (res.Download != nil) {
				t.Errorf("flows: upload %v download %v", res.Upload != nil, res.Download != nil)
			}
		})
	}
}

func TestMeterUDPLossAndOrder(t *testing.T) {
	s := settings{UDP: true, Streams: 1, Duration: 1000, Interval: 500, Direction: "upload"}
	start := time.Now().Add(-2 * time.Second)
	m := newMeter(Upload, s, start, nil)
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	// 0..9 sent; 3 and 7 lost, 5 arrives after 6, 9 (the last) lost.
	type pkt struct {
		seq uint64
		ms  int
	}
	add := func(ps ...pkt) {
		for _, x := range ps {
			m.addPacket(0, udpHeader{seq: x.seq, sentNs: int64(x.ms) * 1e6}, 100, at(x.ms), m.startFine+int64(x.ms)*1e6)
		}
	}
	add(pkt{0, 10}, pkt{1, 20}, pkt{2, 30}, pkt{4, 50})
	m.mu.Lock()
	m.cut(0, 500*time.Millisecond)
	m.mu.Unlock()
	add(pkt{6, 600}, pkt{5, 610}, pkt{8, 700})
	f := m.finish([]int64{10})
	if f.Sum.Packets != 7 || f.Sum.Lost != 3 || f.Sum.OutOfOrder != 1 {
		t.Errorf("total: %+v, want 7 arrived, 3 lost, 1 out of order", f.Sum)
	}
	if a, b := f.Intervals[0].Sum, f.Intervals[1].Sum; a.Lost != 1 || b.Lost != 2 || b.OutOfOrder != 1 {
		t.Errorf("intervals: %+v / %+v, want 1 lost, then 2 lost and 1 out of order", a, b)
	}
}

func TestRefusals(t *testing.T) {
	addr, reports := server(t, &Server{MaxDuration: 2 * time.Second, MaxStreams: 2, MaxBitrate: 10_000_000})
	for name, c := range map[string]*Client{
		"too long":         {Duration: 3 * time.Second},
		"too many streams": {Streams: 3, Duration: time.Second},
		"too fast (UDP)":   {UDP: true, Bitrate: 20_000_000, Duration: time.Second},
		"too fast (TCP)":   {Bitrate: 20_000_000, Duration: time.Second},
	} {
		_, err := c.Run(context.Background(), addr)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v, want refused", name, err)
		}
	}
	// A TCP test with no rate is not limited by MaxBitrate.
	if _, err := (&Client{Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond}).Run(context.Background(), addr); err != nil {
		t.Errorf("an unpaced TCP test: %v", err)
	}
	r := waitReports(t, reports, 5)
	refused := 0
	for _, x := range r {
		if errors.Is(x.Err, ErrRefused) {
			refused++
		}
	}
	if refused != 4 || len(r) != 5 {
		t.Errorf("%d reports, %d refused; want 5 and 4", len(r), refused)
	}
}

func TestOneTestAtATime(t *testing.T) {
	addr, _ := server(t, &Server{})
	started := make(chan struct{})
	var once sync.Once
	done := make(chan error, 1)
	go func() {
		_, err := (&Client{Duration: 1500 * time.Millisecond, Interval: 100 * time.Millisecond,
			OnInterval: func(Interval) { once.Do(func() { close(started) }) }}).Run(context.Background(), addr)
		done <- err
	}()
	<-started
	_, err := (&Client{Duration: time.Second}).Run(context.Background(), addr)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "another test") {
		t.Errorf("a second test while one runs: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("the first test: %v", err)
	}
	if _, err := (&Client{Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond}).Run(context.Background(), addr); err != nil {
		t.Errorf("a test after it: %v", err)
	}
}

// A client starts its next test the moment it has the last one's results,
// while the server may still be closing that test's sockets and reporting it.
// The next test is not refused for it: the server lets go of a test before
// OnTest (slow here on purpose) and waits, a little, for a test past its end.
func TestBackToBackTests(t *testing.T) {
	addr, reports := server(t, &Server{OnTest: func(Report) { time.Sleep(300 * time.Millisecond) }})
	for i := 0; i < 6; i++ {
		c := &Client{Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond}
		if i%2 == 1 {
			c.UDP, c.Bitrate = true, 1_000_000
		}
		if _, err := c.Run(context.Background(), addr); err != nil {
			t.Fatalf("test %d, right after the one before: %v", i+1, err)
		}
	}
	time.Sleep(400 * time.Millisecond) // the last OnTest
	for _, r := range reports() {
		if r.Err != nil {
			t.Errorf("report: %v", r.Err)
		}
	}
}

func TestCount(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(ln.Addr().String())
	done := make(chan error, 1)
	go func() { done <- (&Server{Count: 2}).Serve(context.Background(), ln) }()
	c := &Client{Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond}
	for i := range 2 {
		if _, err := c.Run(context.Background(), addr); err != nil {
			t.Fatalf("test %d: %v", i+1, err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Count tests")
	}
}

// raw is a hand-made client, for what a real one never sends.
func raw(t *testing.T, addr netip.AddrPort, preamble []byte, lines ...string) (string, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * HandshakeTimeout))
	_, _ = c.Write(preamble)
	for _, l := range lines {
		_, _ = c.Write([]byte(l))
	}
	b, err := bufio.NewReader(c).ReadString('\n')
	return b, err
}

func TestProtocolEdges(t *testing.T) {
	addr, reports := server(t, &Server{})
	hello := func(s settings) string { b, _ := json.Marshal(message{Hello: &s}); return string(b) + "\n" }
	good := settings{Version: Version, Direction: "upload", Streams: 1, Duration: 1000, Interval: 1000, Block: 1000}

	// A newer protocol version is refused, saying which this server speaks.
	got, _ := raw(t, addr, append([]byte(magic), kindControl, Version+1), hello(good))
	if !strings.Contains(got, "protocol version 1, not 2") {
		t.Errorf("a newer version: %q", got)
	}
	// A hello that does not make sense.
	bad := good
	bad.Streams = 0
	if got, _ = raw(t, addr, controlPreamble(), hello(bad)); !strings.Contains(got, "streams must be") {
		t.Errorf("0 streams: %q", got)
	}
	bad = good
	bad.Direction = "sideways"
	if got, _ = raw(t, addr, controlPreamble(), hello(bad)); !strings.Contains(got, "unknown direction") {
		t.Errorf("a direction that is none: %q", got)
	}
	// Not JSON, a truncated hello, an oversized line, no preamble: closed,
	// with nothing said.
	for name, c := range map[string]struct {
		pre  []byte
		line string
	}{
		"not JSON":     {controlPreamble(), "hello there\n"},
		"truncated":    {controlPreamble(), `{"hello":{"version":1,`},
		"no preamble":  {[]byte("GET / HTTP/1.1\r\n"), "\r\n"},
		"unknown kind": {append([]byte(magic), 'X'), ""},
		"oversized":    {controlPreamble(), strings.Repeat("x", 64<<10)},
	} {
		if got, err := raw(t, addr, c.pre, c.line); got != "" || err == nil {
			t.Errorf("%s: answered %q (%v), want the connection closed", name, got, err)
		}
	}
	if r := waitReports(t, reports, 3); len(r) != 3 {
		t.Errorf("%d reports, want the 3 refusals only", len(r))
	}
}

func TestASilentClientIsDropped(t *testing.T) {
	addr, _ := server(t, &Server{})
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(3 * HandshakeTimeout))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("a silent connection: %v, want it closed", err)
	}
	if d := time.Since(start); d < HandshakeTimeout-time.Second || d > HandshakeTimeout+2*time.Second {
		t.Errorf("closed after %s, want about %s", d, HandshakeTimeout)
	}
}

func TestAClientThatVanishes(t *testing.T) {
	addr, reports := server(t, &Server{})
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{Duration: 5 * time.Second, Interval: 100 * time.Millisecond}
	var once sync.Once
	c.OnInterval = func(Interval) { once.Do(cancel) }
	start := time.Now()
	_, err := c.Run(ctx, addr)
	if err == nil {
		t.Error("a cancelled test returned no error")
	}
	// The server notices and is free again well before the test's end.
	deadline := time.Now().Add(8 * time.Second)
	for len(reports()) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if len(reports()) != 1 {
		t.Fatal("the server never finished the vanished test")
	}
	if _, err := (&Client{Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond}).Run(context.Background(), addr); err != nil {
		t.Errorf("a test after the vanished one: %v (after %s)", err, time.Since(start))
	}
}

func TestADataConnectionFromAStranger(t *testing.T) {
	addr, _ := server(t, &Server{})
	// A data connection with a token no test has is closed at once.
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = c.Write(dataPreamble(newToken(), Upload, 1))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("a stranger's data connection: %v, want it closed", err)
	}
}

func TestClientChecksItsFields(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:9") // never reached
	for name, c := range map[string]*Client{
		"negative duration": {Duration: -time.Second},
		"short interval":    {Interval: 10 * time.Millisecond},
		"omit everything":   {Duration: time.Second, Omit: time.Second},
		"UDP with no rate":  {UDP: true},
		"UDP too small":     {UDP: true, Bitrate: 1e6, BlockSize: 8},
		"TCP block too big": {BlockSize: MaxTCPBlock + 1},
		"too many streams":  {Streams: MaxStreams + 1},
	} {
		if _, err := c.Run(context.Background(), addr); err == nil || errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v, want it refused before connecting", name, err)
		}
	}
}

func TestServerChecksItsFields(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	if err := (&Server{MaxStreams: MaxStreams + 1}).Serve(context.Background(), ln); err == nil {
		t.Error("MaxStreams over the limit was accepted")
	}
}

// flaky is a listener whose Accept fails a few times first, as one does
// when the process is out of file descriptors.
type flaky struct {
	net.Listener
	fails int
}

func (f *flaky) Accept() (net.Conn, error) {
	if f.fails > 0 {
		f.fails--
		return nil, errors.New("accept: too many open files")
	}
	return f.Listener.Accept()
}

func TestServeWaitsOutAcceptErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(ln.Addr().String())
	done := make(chan error, 1)
	go func() { done <- (&Server{Count: 1}).Serve(context.Background(), &flaky{Listener: ln, fails: 4}) }()
	if _, err := (&Client{Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond}).Run(context.Background(), addr); err != nil {
		t.Fatalf("a test after four failed accepts: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
}

func TestSource(t *testing.T) {
	addr, reports := server(t, &Server{})
	src := func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	for _, udp := range []bool{false, true} {
		c := &Client{UDP: udp, Bitrate: 1_000_000, Duration: 200 * time.Millisecond, Interval: 100 * time.Millisecond, Source: src}
		if _, err := c.Run(context.Background(), addr); err != nil {
			t.Fatalf("udp=%v from 127.0.0.1: %v", udp, err)
		}
	}
	if r := waitReports(t, reports, 2); len(r) != 2 || r[0].Client.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("reports: %+v", r)
	}
	fail := &Client{Source: func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, errors.New("no such interface") }}
	if _, err := fail.Run(context.Background(), addr); err == nil || !strings.Contains(err.Error(), "no such interface") {
		t.Errorf("a Source that fails: %v", err)
	}
}
