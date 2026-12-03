package ping

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrNoReply is a request's error when nothing came back within
// Pinger.Timeout.
var ErrNoReply = errors.New("no reply")

// SocketError is a request's error when no ICMP socket could be opened for its
// address family, or the socket refused a setting. It holds why each kind of
// socket tried failed; see the package documentation for which systems have
// which.
type SocketError struct {
	Family string // "IPv4" or "IPv6"
	Err    error  // why the datagram socket failed, or a setting was refused; nil if not tried
	RawErr error  // why the raw socket failed; nil if not tried
}

func (e *SocketError) Error() string {
	var b strings.Builder
	b.WriteString("cannot open an ICMP socket for " + e.Family)
	if e.Err != nil {
		b.WriteString(": " + e.Err.Error())
	}
	if e.RawErr != nil {
		if e.Err != nil {
			b.WriteString("; raw socket: ")
		} else {
			b.WriteString(": ")
		}
		b.WriteString(e.RawErr.Error())
	}
	return b.String()
}

// Unwrap returns the errors behind e, so errors.Is can find a system error
// such as syscall.EPROTONOSUPPORT or syscall.EACCES in it.
func (e *SocketError) Unwrap() []error {
	var errs []error
	for _, err := range []error{e.Err, e.RawErr} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// ICMPError is a request's error when an ICMP error came back instead of an
// echo reply: from a router on the way, or from the destination's own host.
type ICMPError struct {
	Type, Code int        // the ICMP (IPv4) or ICMPv6 type and code
	IPv6       bool       // Type and Code are ICMPv6's
	From       netip.Addr // who sent it
	MTU        int        // the next-hop MTU, for "fragmentation needed" and "packet too big"
}

func (e *ICMPError) Error() string {
	s := e.describe()
	if e.MTU > 0 {
		s += fmt.Sprintf(" (MTU %d)", e.MTU)
	}
	if e.From.IsValid() {
		s += " from " + e.From.String()
	}
	return s
}

// Unreachable reports whether e is a "destination unreachable" message.
func (e *ICMPError) Unreachable() bool {
	if e.IPv6 {
		return e.Type == 1
	}
	return e.Type == 3
}

// TimeExceeded reports whether e is a "time exceeded" message: the request ran
// out of hops (Code 0), or its fragments were not all reassembled (Code 1).
func (e *ICMPError) TimeExceeded() bool {
	if e.IPv6 {
		return e.Type == 3
	}
	return e.Type == 11
}

// TooBig reports whether the request was too big for a link on the way:
// "fragmentation needed" for IPv4, "packet too big" for IPv6. MTU holds the
// link's MTU when the router said.
func (e *ICMPError) TooBig() bool {
	if e.IPv6 {
		return e.Type == 2
	}
	return e.Type == 3 && e.Code == 4
}

var unreachable4 = map[int]string{
	0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable",
	4: "fragmentation needed", 5: "source route failed", 6: "destination network unknown",
	7: "destination host unknown", 8: "source host isolated", 9: "network administratively prohibited",
	10: "host administratively prohibited", 11: "network unreachable for type of service",
	12: "host unreachable for type of service", 13: "communication administratively prohibited",
	14: "host precedence violation", 15: "precedence cutoff in effect",
}

var unreachable6 = map[int]string{
	0: "no route to destination", 1: "communication administratively prohibited",
	2: "beyond scope of source address", 3: "address unreachable", 4: "port unreachable",
	5: "source address failed ingress/egress policy", 6: "reject route to destination",
}

func (e *ICMPError) describe() string {
	unreachable, kind := unreachable4, "ICMP"
	if e.IPv6 {
		unreachable, kind = unreachable6, "ICMPv6"
	}
	switch {
	case e.Unreachable():
		if s, ok := unreachable[e.Code]; ok {
			return "destination unreachable: " + s
		}
		return fmt.Sprintf("destination unreachable (code %d)", e.Code)
	case e.TooBig():
		return "packet too big"
	case e.TimeExceeded() && e.Code == 0:
		if e.IPv6 {
			return "hop limit exceeded in transit"
		}
		return "time to live exceeded in transit"
	case e.TimeExceeded() && e.Code == 1:
		return "fragment reassembly time exceeded"
	case !e.IPv6 && e.Type == 12, e.IPv6 && e.Type == 4:
		return fmt.Sprintf("parameter problem (code %d)", e.Code)
	}
	return fmt.Sprintf("%s type %d code %d", kind, e.Type, e.Code)
}
