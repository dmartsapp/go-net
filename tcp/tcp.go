// Package tcp checks TCP ports: whether a connection opens, how long it took,
// and when it does not, why. It is what shint's telnet and nmap commands do for
// each address and port.
//
//	c := &tcp.Checker{Timeout: 3 * time.Second}
//	r := c.Check(ctx, netip.MustParseAddrPort("192.0.2.10:443"))
//	fmt.Println(r) // 192.0.2.10:443 open in 12.345ms
//
// Names are looked up first, with go-net's dns package or any other way; a
// Checker only takes addresses, so each address of a name is checked on its
// own.
package tcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/dmartsapp/go-net/v3/internal/clock"
)

// DefaultTimeout is how long a check waits for the connection when
// Checker.Timeout is zero.
const DefaultTimeout = 5 * time.Second

// Checker holds the settings for checking ports. Its zero value is ready to use,
// and one Checker can be used by several goroutines at the same time.
type Checker struct {
	// Timeout is how long each check waits for the connection to open. Zero
	// means DefaultTimeout.
	Timeout time.Duration

	// Source picks the local address to connect to each destination from (see
	// go-net's source package). nil, or a zero netip.Addr, leaves the choice to
	// the system. When Source returns an error, the check fails with it and
	// nothing is sent.
	Source func(dst netip.Addr) (netip.Addr, error)
}

// Result is the outcome of one check.
type Result struct {
	Addr  netip.AddrPort // where the connection went
	Local netip.AddrPort // where it left from; the zero value when it did not open
	Start time.Time      // when the check began
	Took  time.Duration  // until the connection opened, or the check failed
	Err   error          // nil when the port is open
}

// Check opens a TCP connection to dst and closes it straight away. ctx ends the
// check early (its error is then the Result's); Timeout limits it.
func (c *Checker) Check(ctx context.Context, dst netip.AddrPort) Result {
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	r := Result{Addr: dst, Start: time.Now()}
	if !dst.Addr().IsValid() {
		r.Err = errors.New("tcp: no address to connect to")
		return r
	}
	d := net.Dialer{Timeout: c.Timeout}
	if d.Timeout == 0 {
		d.Timeout = DefaultTimeout
	}
	if c.Source != nil {
		src, err := c.Source(dst.Addr())
		switch {
		case err != nil:
			r.Err = err
			return r
		case src.IsValid():
			d.LocalAddr = &net.TCPAddr{IP: src.Unmap().AsSlice(), Zone: src.Zone()}
		}
	}
	network := "tcp6"
	if dst.Addr().Is4() {
		network = "tcp4"
	}
	start := clock.Now()
	conn, err := d.DialContext(ctx, network, dst.String())
	r.Took = clock.Since(start)
	if err != nil {
		r.Err = err
		return r
	}
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		r.Local = a.AddrPort()
		r.Local = netip.AddrPortFrom(r.Local.Addr().Unmap(), r.Local.Port())
	}
	_ = conn.Close()
	return r
}

// String formats r on one line: "192.0.2.10:443 open in 12.345ms", or the state
// and the error.
func (r Result) String() string {
	took := fmt.Sprintf("%.3fms", float64(r.Took)/float64(time.Millisecond))
	if r.Err == nil {
		return fmt.Sprintf("%s open in %s", r.Addr, took)
	}
	return fmt.Sprintf("%s %s after %s: %v", r.Addr, r.State(), took, r.Err)
}

// State is what a check found, in nmap's terms.
type State int

const (
	// Open: the connection opened; something listens on the port.
	Open State = iota
	// Closed: the host refused the connection; it is up, and nothing listens.
	Closed
	// Filtered: nothing came back in time. A firewall drops the connection, or
	// the host is down.
	Filtered
	// Unreachable: the system or a router said there is no way to the host
	// (no route, or no answer to the neighbour lookup on the local network).
	Unreachable
	// Failed: anything else, such as an ended context, a Source error, or a
	// system that cannot use the address family.
	Failed
)

func (s State) String() string {
	switch s {
	case Open:
		return "open"
	case Closed:
		return "closed"
	case Filtered:
		return "filtered"
	case Unreachable:
		return "unreachable"
	}
	return "failed"
}

// State says what the check found.
func (r Result) State() State {
	var ne net.Error
	switch {
	case r.Err == nil:
		return Open
	case isErrno(r.Err, refused):
		return Closed
	case isErrno(r.Err, unreachable):
		return Unreachable
	case errors.Is(r.Err, context.Canceled):
		return Failed
	case errors.As(r.Err, &ne) && ne.Timeout():
		return Filtered
	}
	return Failed
}
