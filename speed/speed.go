// Package speed measures the throughput between two machines, as iperf3
// does: a [Server] listens on one, a [Client] on the other connects and sends
// (or receives, or both), and the receiving side counts what actually arrived,
// interval by interval. It is what shint's speed and listen speed commands
// do.
//
//	// on the far machine
//	ln, _ := net.Listen("tcp", ":5201")
//	err := (&speed.Server{}).Serve(ctx, ln)
//
//	// here
//	c := &speed.Client{Duration: 10 * time.Second, OnInterval: func(i speed.Interval) { fmt.Println(i) }}
//	res, err := c.Run(ctx, netip.MustParseAddrPort("192.0.2.7:5201"))
//	fmt.Println(res.Upload.Sum)
//
// It measures TCP goodput - the bytes the receiving program read, per stream
// and in total - and, for UDP, what arrived of datagrams sent at a set rate:
// loss, datagrams out of order and jitter (RFC 3550's running estimate). The
// receiver's numbers are the result: what a sender wrote into its socket is
// not throughput. The data is random, so a link or a WAN optimizer that
// compresses cannot make the path look faster than it is.
//
// The protocol is go-net's own (documented in PROTOCOL.md next to this
// package), small, and not iperf3's: a go-net client talks to a go-net
// server only. A server is a service anyone who can reach its port can use,
// so it has limits of its own (the longest test, the most streams, the
// highest rate), runs one test at a time, and only ever sends to the address
// a test's control connection came from: a client cannot point it at a third
// party.
//
// It measures application-to-application throughput through both machines'
// TCP/IP stacks, with one Go process at each end: on paths of 10 Gbit/s and
// more, several streams ([Client.Streams]) and the CPU matter. Firewalls,
// proxies and shapers on the path are part of what is measured.
package speed

import (
	"errors"
	"fmt"
	"time"
)

// Defaults, and the limits every client and server keeps to.
const (
	// DefaultDuration (10 seconds) is how long a test sends when
	// [Client.Duration] is zero.
	DefaultDuration = 10 * time.Second

	// DefaultInterval (1 second) is the length of an interval when
	// [Client.Interval] is zero.
	DefaultInterval = time.Second

	// MinInterval (100 milliseconds) is the shortest interval.
	MinInterval = 100 * time.Millisecond

	// DefaultTCPBlock (128 KiB) is the size of each write to a TCP stream
	// when [Client.BlockSize] is zero.
	DefaultTCPBlock = 128 << 10

	// MaxTCPBlock (1 MiB) is the largest TCP write.
	MaxTCPBlock = 1 << 20

	// DefaultUDPSize (1400 bytes) is the size of each UDP datagram's payload
	// when [Client.BlockSize] is zero: under the path MTU of 1500-byte
	// Ethernet, IPv6 and most tunnels included, so nothing is fragmented.
	DefaultUDPSize = 1400

	// MinUDPSize (32 bytes) is the smallest UDP payload: it carries a
	// 27-byte header (test, sequence number, send time, stream).
	MinUDPSize = 32

	// MaxUDPSize (65507 bytes) is the largest UDP payload: the largest IPv4
	// datagram less its 20-byte IP and 8-byte UDP headers. Over the path MTU
	// it is fragmented, and losing one fragment loses the datagram.
	MaxUDPSize = 65507

	// MaxStreams (128) is the most streams in each direction any test may
	// have; a [Server] allows fewer by default ([DefaultMaxStreams]).
	MaxStreams = 128

	// DefaultMaxDuration (60 seconds) is a Server's longest test when
	// [Server.MaxDuration] is zero.
	DefaultMaxDuration = 60 * time.Second

	// DefaultMaxStreams (16) is a Server's most streams in each direction
	// when [Server.MaxStreams] is zero.
	DefaultMaxStreams = 16

	// DefaultMaxBitrate (1 Gbit/s) is the highest rate, in bits per second
	// in each direction, a Server accepts for a paced test (all UDP tests,
	// and TCP ones with a [Client.Bitrate]) when [Server.MaxBitrate] is
	// zero. A TCP test with no rate goes as fast as TCP goes.
	DefaultMaxBitrate = 1_000_000_000

	// HandshakeTimeout (5 seconds) is how long either side waits for the
	// other at each step before the data flows: the hello, the answer, the
	// data connections or UDP streams. A connection that says nothing for
	// this long is closed.
	HandshakeTimeout = 5 * time.Second

	// Version (1) is the protocol version this package speaks. A server
	// refuses a client of another version, saying which it speaks.
	Version = 1
)

// ErrRefused is the error, wrapped with the server's reason, that
// [Client.Run] returns when the server refuses the test: it asked for more
// than the server allows, the server is busy with another test, or it speaks
// another protocol version. Test for it with errors.Is.
var ErrRefused = errors.New("the server refused the test")

// Direction is which way the data goes, seen from the client.
type Direction int

const (
	// Upload: the client sends and the server receives. The default.
	Upload Direction = iota
	// Download: the server sends and the client receives (iperf3's
	// --reverse).
	Download
	// Both: both at once, each on its own streams (iperf3's --bidir).
	Both
)

// String is "upload", "download" or "both".
func (d Direction) String() string {
	switch d {
	case Upload:
		return "upload"
	case Download:
		return "download"
	case Both:
		return "both"
	}
	return fmt.Sprintf("Direction(%d)", int(d))
}

// directions are the one-way flows a test has: Upload, Download or both.
func (d Direction) directions() []Direction {
	if d == Both {
		return []Direction{Upload, Download}
	}
	return []Direction{d}
}

// Count is what one stream - or, as a sum, all of a direction's streams -
// delivered in some span of time, counted by the receiver.
type Count struct {
	// Stream is the stream, 1 to [Client.Streams]; 0 in a sum.
	Stream int

	// Duration is the span counted.
	Duration time.Duration

	// Bytes is how many bytes the receiver got: for UDP, of payload.
	Bytes int64

	// Packets is how many UDP datagrams arrived; 0 for TCP.
	Packets int64

	// Lost is how many UDP datagrams did not arrive: in an interval, the
	// gaps in the sequence numbers seen; in a total, those the sender sent
	// less those that arrived. 0 for TCP.
	Lost int64

	// OutOfOrder is how many UDP datagrams arrived after one sent later
	// than them. 0 for TCP.
	OutOfOrder int64

	// Jitter is RFC 3550's running estimate of how much the datagrams'
	// transit time varies, at the end of the span; in a sum, the streams'
	// average. 0 for TCP.
	Jitter time.Duration
}

// BitsPerSecond is the rate Bytes arrived at over Duration; 0 for a zero
// Duration.
func (c Count) BitsPerSecond() float64 {
	if c.Duration <= 0 {
		return 0
	}
	return float64(c.Bytes) * 8 / c.Duration.Seconds()
}

// LossPercent is Lost as a percentage of the datagrams sent in the span
// (those that arrived plus those lost); 0 when none were.
func (c Count) LossPercent() float64 {
	if c.Packets+c.Lost <= 0 {
		return 0
	}
	return float64(c.Lost) * 100 / float64(c.Packets+c.Lost)
}

// Interval is what arrived in one direction in one interval of a test, as
// the receiver counted it.
type Interval struct {
	// Direction is Upload or Download.
	Direction Direction

	// Index is the interval's number, from 0.
	Index int

	// Start and End are when the interval began and ended, since the
	// receiver started counting. The last interval ends when the last data
	// arrived, so it may be longer than the rest.
	Start, End time.Duration

	// Omitted is true for an interval inside [Client.Omit]: it is reported,
	// and left out of the totals.
	Omitted bool

	// Streams is each stream's count; Sum is theirs together.
	Streams []Count
	Sum     Count
}

// String is the interval in one line, for a quick look: its span,
// direction, bytes and rate, and for UDP the loss and jitter.
func (i Interval) String() string {
	s := fmt.Sprintf("%s %6.2f-%6.2fs %d bytes %.1f Mbit/s", i.Direction, i.Start.Seconds(), i.End.Seconds(), i.Sum.Bytes, i.Sum.BitsPerSecond()/1e6)
	if i.Sum.Packets > 0 || i.Sum.Lost > 0 {
		s += fmt.Sprintf(" lost %d/%d (%.2f%%) jitter %s", i.Sum.Lost, i.Sum.Packets+i.Sum.Lost, i.Sum.LossPercent(), i.Sum.Jitter)
	}
	if i.Omitted {
		s += " (omitted)"
	}
	return s
}

// Flow is one direction of a finished test.
type Flow struct {
	// Direction is Upload or Download.
	Direction Direction

	// Intervals are the receiver's counts, interval by interval, omitted
	// ones included.
	Intervals []Interval

	// Streams is each stream's total and Sum all of them, over the
	// intervals not omitted: the result.
	Streams []Count
	Sum     Count

	// SentBytes and SentPackets are what the sender sent: bytes written,
	// and for UDP the datagrams.
	SentBytes, SentPackets int64
}

// Result is a finished test.
type Result struct {
	// The test as it ran: the settings after defaults.
	Direction Direction
	UDP       bool
	Streams   int
	Duration  time.Duration
	Interval  time.Duration
	Omit      time.Duration
	Bitrate   int64
	BlockSize int

	// Upload and Download are the two directions; nil for one the test did
	// not have.
	Upload, Download *Flow
}

// settings are a test's parameters, as the hello carries them.
type settings struct {
	Version   int    `json:"version"`
	UDP       bool   `json:"udp"`
	Direction string `json:"direction"`
	Streams   int    `json:"streams"`
	Duration  int64  `json:"duration_ms"`
	Interval  int64  `json:"interval_ms"`
	Omit      int64  `json:"omit_ms"`
	Bitrate   int64  `json:"bitrate"`
	Block     int    `json:"block"`
}

func (s settings) direction() (Direction, error) {
	for _, d := range []Direction{Upload, Download, Both} {
		if s.Direction == d.String() {
			return d, nil
		}
	}
	return 0, fmt.Errorf("unknown direction %q", s.Direction)
}

func (s settings) duration() time.Duration { return time.Duration(s.Duration) * time.Millisecond }
func (s settings) interval() time.Duration { return time.Duration(s.Interval) * time.Millisecond }
func (s settings) omit() time.Duration     { return time.Duration(s.Omit) * time.Millisecond }

// check is the test's own sense: what any client and server require.
func (s settings) check() error {
	if _, err := s.direction(); err != nil {
		return err
	}
	switch {
	case s.Streams < 1 || s.Streams > MaxStreams:
		return fmt.Errorf("streams must be 1 to %d, not %d", MaxStreams, s.Streams)
	case s.Duration <= 0:
		return fmt.Errorf("the duration must be more than 0, not %s", s.duration())
	case s.interval() < MinInterval:
		return fmt.Errorf("the interval must be at least %s, not %s", MinInterval, s.interval())
	case s.Omit < 0 || s.Omit >= s.Duration:
		return fmt.Errorf("the time omitted must be from 0 to less than the duration (%s), not %s", s.duration(), s.omit())
	case s.Bitrate < 0:
		return fmt.Errorf("the bitrate must not be negative, not %d", s.Bitrate)
	case s.UDP && s.Bitrate == 0:
		return errors.New("a UDP test needs a bitrate: without one it would flood the path")
	case s.UDP && (s.Block < MinUDPSize || s.Block > MaxUDPSize):
		return fmt.Errorf("a UDP datagram's payload must be %d to %d bytes, not %d", MinUDPSize, MaxUDPSize, s.Block)
	case !s.UDP && (s.Block < 1 || s.Block > MaxTCPBlock):
		return fmt.Errorf("a TCP block must be 1 to %d bytes, not %d", MaxTCPBlock, s.Block)
	}
	return nil
}

func (s settings) result(d Direction) *Result {
	return &Result{Direction: d, UDP: s.UDP, Streams: s.Streams, Duration: s.duration(), Interval: s.interval(),
		Omit: s.omit(), Bitrate: s.Bitrate, BlockSize: s.Block}
}
