# speed

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/speed.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/speed)

Measures the throughput between two machines, as iperf3 does: a server on one, a client on the other, and the receiving side counts what actually arrived, interval by interval. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `speed` and `listen speed` commands run. The standard library is its only dependency.

```bash
go get github.com/dmartsapp/go-net/speed@latest
```

```go
import "github.com/dmartsapp/go-net/speed"

// On the far machine:
ln, err := net.Listen("tcp", ":5201")
err = (&speed.Server{}).Serve(ctx, ln)

// Here:
c := &speed.Client{
	Direction:  speed.Upload, // Download (iperf3's --reverse), Both (--bidir)
	Streams:    4,
	Duration:   10 * time.Second,
	OnInterval: func(i speed.Interval) { fmt.Println(i) },
}
res, err := c.Run(ctx, netip.MustParseAddrPort("192.0.2.7:5201"))
fmt.Printf("%.1f Mbit/s\n", res.Upload.Sum.BitsPerSecond()/1e6)
```

What it measures:

- **TCP goodput:** the bytes the receiving program read, per stream and in total. The receiver's count is the result; what the sender wrote into its socket is not throughput.
- **UDP:** datagrams sent at a set rate (`UDP: true, Bitrate: 100_000_000`), and what arrived of them: **loss**, datagrams **out of order**, and **jitter** (RFC 3550's running estimate).
- **Intervals** (`Interval`, one second by default) as the receiver counts them, and totals; `Omit` leaves TCP's slow start out of the totals.
- **Random data**, so a link or WAN optimizer that compresses cannot make the path look faster than it is.

## Defaults and limits

| Setting | Default | Limit |
|---|---|---|
| `Client.Streams` | 1 | `MaxStreams` (128) |
| `Client.Duration` | 10 s | the server's `MaxDuration` |
| `Client.Interval` | 1 s | at least 100 ms |
| `Client.BlockSize` | 128 KiB (TCP), 1400 bytes (UDP) | 1 MiB (TCP); 32 to 65507 bytes (UDP) |
| `Client.Bitrate` | 0: TCP as fast as it goes | required for UDP; the server's `MaxBitrate` for a paced test |
| `Server.MaxDuration` | 60 s | |
| `Server.MaxStreams` | 16 in each direction | 128 |
| `Server.MaxBitrate` | 1 Gbit/s in each direction, for UDP and paced TCP | |

## The server is a service

Anyone who can reach its port can run a test, so a `Server`:

- **only ever sends to the test's own client**: over the TCP connections that client opened, or for UDP to the ports its open datagrams came from, which must be the control connection's address. It cannot be pointed at a third party.
- runs **one test at a time**, and refuses tests over its limits, telling the client why (`errors.Is(err, speed.ErrRefused)`).
- closes connections that say nothing within 5 seconds, and ends every test at most 10 seconds past its duration, whatever the client does.
- needs no privileges: any port above 1024 works.

## The protocol

go-net's own, documented in [PROTOCOL.md](PROTOCOL.md): one port for everything, a preamble on each TCP connection, JSON lines for control. It is not iperf3's: a go-net client talks to a go-net server only.

## What it measures, exactly

Application-to-application throughput through both machines' TCP/IP stacks, with one Go process at each end. On paths of 10 Gbit/s and more, several streams matter, and the CPU can be the limit. Firewalls, proxies and traffic shapers on the path are part of what is measured.
