package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dmartsapp/go-net/dns/internal/clock"
)

// DefaultTimeout (5 seconds) is how long a [Client] waits for each server when
// [Client.Timeout] is zero, and how long each of a [Reverser]'s lookups may
// take when [Reverser.Timeout] is zero.
const DefaultTimeout = 5 * time.Second

// ednsPayload is the UDP payload size announced in the EDNS0 option: 1232 bytes
// is what the DNS community settled on (DNS Flag Day 2020) as the most that
// crosses the internet without IP fragmentation.
const ednsPayload = 1232

// Client asks DNS servers questions directly, as dig does, and returns their
// whole answer: the response code, the flags, every section. Its zero value asks
// the system's DNS servers ([SystemServers]). One Client can be used by several
// goroutines at the same time, and it keeps nothing between questions.
//
// Each question carries a random ID and the EDNS0 option announcing a 1232-byte
// UDP payload (the size DNS Flag Day 2020 settled on, the most that crosses the
// internet without fragmentation); a reply whose ID, question or flags do not
// match is ignored, as a forged or stray one, and the wait goes on. Queries
// need no privilege.
type Client struct {
	// Servers are asked in order until one answers. nil means the system's
	// servers (SystemServers).
	Servers []netip.AddrPort

	// Network "ip4" or "ip6" keeps to the servers of that family; "" or "ip"
	// uses them all.
	Network string

	// Timeout is how long each server gets to answer. Zero means
	// DefaultTimeout.
	Timeout time.Duration

	// TCP asks over TCP only. By default a question goes over UDP, and again
	// over TCP when the UDP answer is truncated.
	TCP bool

	// NoRecurse clears the "recursion desired" bit: the server answers only
	// from what it knows itself, as an authoritative server does.
	NoRecurse bool

	// Source picks the local address the queries leave from (see go-net's
	// iface module). nil, or a zero netip.Addr, leaves it to the system.
	Source func(dst netip.Addr) (netip.Addr, error)
}

// Answer is a server's answer to one question.
type Answer struct {
	Name string // the name asked for, fully qualified
	Type Type   // the type asked for

	Msg        dnsmessage.Message // the whole reply
	Server     netip.AddrPort     // who answered; the zero value for an answer from the hosts file
	Transport  string             // "udp", "tcp", or "hosts" (HostsAnswer)
	RetriedTCP bool               // the UDP answer was truncated, and this is the TCP one
	Skipped    []Skipped          // the servers asked before, which did not answer
	Took       time.Duration      // the exchange with Server
}

// Skipped is a server that did not answer, and why.
type Skipped struct {
	Server netip.AddrPort
	Err    error
}

// String is the server and why it was skipped, as in
// "192.0.2.53:53 (i/o timeout)".
func (s Skipped) String() string { return fmt.Sprintf("%s (%s)", s.Server, ShortError(s.Err)) }

// NoAnswerError is Query's error when no server answered. Skipped lists every
// server asked, in order, with why each gave nothing (a timeout, a refused
// connection, only replies that did not match the question).
type NoAnswerError struct{ Skipped []Skipped }

// Error lists the servers and why each gave nothing, as in
// "no DNS server answered: 192.0.2.53:53 (i/o timeout), 192.0.2.54:53
// (connection refused)".
func (e *NoAnswerError) Error() string {
	parts := make([]string, len(e.Skipped))
	for i, s := range e.Skipped {
		parts[i] = s.String()
	}
	return "no DNS server answered: " + strings.Join(parts, ", ")
}

// Query asks for the records of type t at name. name is a host name, qualified
// or not (see [NormalizeName]; it is not completed with search domains, as
// dig's is not); for a PTR query give [ReverseName]'s result.
//
// The servers ([Client.Servers], or the system's) are asked in order, one at a
// time, each for up to [Client.Timeout], and the first to answer at all gives
// the [Answer], whatever its response code: NXDOMAIN is an answer. The servers
// asked before it, which sent nothing in time, refused the connection or the
// like, are in [Answer.Skipped]. A truncated UDP answer is asked again over
// TCP ([Answer.RetriedTCP]). A server that rejects the EDNS option (FORMERR,
// NOTIMP or BADVERS) is asked again without it. [Answer.Err] says whether the
// answer holds what was asked for.
//
// The error is a [*NoAnswerError] when no server answered; ctx's error when it
// ended first; or why the question could not be asked at all: an invalid name,
// no servers configured, or no server of the [Client.Network] family. An error
// from [Client.Source] skips that server, as a server that does not answer.
func (c *Client) Query(ctx context.Context, name string, t Type) (*Answer, error) {
	fq, err := NormalizeName(name)
	if err != nil {
		return nil, err
	}
	servers, err := c.servers(ctx)
	if err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	var skipped []Skipped
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := clock.Now()
		msg, transport, retried, err := c.exchange(ctx, server, fq, t, timeout)
		if err == nil {
			return &Answer{Name: fq, Type: t, Msg: msg, Server: server, Transport: transport, RetriedTCP: retried,
				Skipped: skipped, Took: clock.Since(start)}, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		skipped = append(skipped, Skipped{Server: server, Err: err})
	}
	return nil, &NoAnswerError{Skipped: skipped}
}

// servers are the servers to ask, in order, of the family Network allows.
func (c *Client) servers(ctx context.Context) ([]netip.AddrPort, error) {
	all, whose := c.Servers, "the given"
	if all == nil {
		var err error
		if all, err = SystemServers(ctx); err != nil {
			return nil, err
		}
		whose = "this machine's"
	}
	if len(all) == 0 {
		return nil, errors.New("dns: no server to ask")
	}
	var out []netip.AddrPort
	for _, s := range all {
		a := s.Addr().Unmap()
		if c.Network == "ip4" && !a.Is4() || c.Network == "ip6" && !a.Is6() {
			continue
		}
		out = append(out, netip.AddrPortFrom(a, s.Port()))
	}
	if len(out) == 0 {
		list := make([]string, len(all))
		for i, s := range all {
			list[i] = s.String()
		}
		family := map[string]string{"ip4": "IPv4", "ip6": "IPv6"}[c.Network]
		return nil, fmt.Errorf("none of %s DNS servers (%s) is an %s address", whose, strings.Join(list, ", "), family)
	}
	return out, nil
}

// exchange asks one server. Over UDP unless TCP is set; a truncated UDP answer
// is asked again over TCP. A server that rejects the EDNS option (FORMERR,
// NOTIMP, BADVERS: some old or odd servers do) is asked again without it.
func (c *Client) exchange(ctx context.Context, server netip.AddrPort, name string, t Type, timeout time.Duration) (msg dnsmessage.Message, transport string, retried bool, err error) {
	edns := true
	for {
		req, err := buildQuery(name, t, !c.NoRecurse, edns)
		if err != nil {
			return msg, "", false, err
		}
		packed, err := req.Pack()
		if err != nil {
			return msg, "", false, err
		}
		transport, retried = "udp", false
		if c.TCP {
			transport = "tcp"
			msg, err = c.tcpExchange(ctx, server, req, packed, timeout)
		} else {
			msg, err = c.udpExchange(ctx, server, req, packed, timeout)
			if err == nil && msg.Truncated {
				transport, retried = "tcp", true
				msg, err = c.tcpExchange(ctx, server, req, packed, timeout)
			}
		}
		if err != nil {
			return msg, transport, retried, err
		}
		if edns && rejectsEDNS(msg) {
			edns = false
			continue
		}
		return msg, transport, retried, nil
	}
}

// buildQuery makes the question. The ID is random, so that a reply not made for
// this question can be told from the one that was.
func buildQuery(name string, t Type, recurse, edns bool) (dnsmessage.Message, error) {
	dnsName, err := dnsmessage.NewName(name)
	if err != nil {
		return dnsmessage.Message{}, fmt.Errorf("invalid name %q: %w", name, err)
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return dnsmessage.Message{}, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: recurse},
		Questions: []dnsmessage.Question{{Name: dnsName, Type: t, Class: dnsmessage.ClassINET}},
	}
	if edns {
		opt := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(".")}, Body: &dnsmessage.OPTResource{}}
		if err := opt.Header.SetEDNS0(ednsPayload, dnsmessage.RCodeSuccess, false); err != nil {
			return dnsmessage.Message{}, err
		}
		msg.Additionals = []dnsmessage.Resource{opt}
	}
	return msg, nil
}

// answers says why reply is not the answer to req, or nil if it is: it must
// carry the same ID, be a response, and repeat the question (a server that
// cannot make sense of a query may leave the question out of an error reply).
func answers(req, reply dnsmessage.Message) error {
	switch {
	case reply.ID != req.ID:
		return errors.New("wrong ID")
	case !reply.Response:
		return errors.New("not a response")
	case len(reply.Questions) == 0:
		if reply.RCode == dnsmessage.RCodeSuccess {
			return errors.New("no question repeated")
		}
		return nil
	}
	q, want := reply.Questions[0], req.Questions[0]
	if q.Type != want.Type || q.Class != want.Class || !strings.EqualFold(q.Name.String(), want.Name.String()) {
		return errors.New("a different question")
	}
	return nil
}

// rejectsEDNS reports whether an answer says "I do not understand EDNS".
func rejectsEDNS(msg dnsmessage.Message) bool {
	if msg.RCode == dnsmessage.RCodeFormatError || msg.RCode == dnsmessage.RCodeNotImplemented {
		return true
	}
	for _, r := range msg.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT && r.Header.ExtendedRCode(msg.RCode) == 16 { // BADVERS
			return true
		}
	}
	return false
}

func (c *Client) dial(ctx context.Context, network string, server netip.AddrPort) (net.Conn, error) {
	if server.Addr().Is4() {
		network += "4"
	} else {
		network += "6"
	}
	var d net.Dialer
	if err := bindSource(&d, network, server.String(), c.Source); err != nil {
		return nil, err
	}
	return d.DialContext(ctx, network, server.String())
}

// udpExchange sends the query and waits for its answer. The socket is connected,
// so the system already drops datagrams from anywhere but the server; anything
// that still arrives and is not the answer to this question (a wrong ID, another
// question, garbage) is ignored and the wait goes on - a forged or stray packet
// must not end the query - and counted, so that a timeout can say so.
func (c *Client) udpExchange(ctx context.Context, server netip.AddrPort, req dnsmessage.Message, packed []byte, timeout time.Duration) (dnsmessage.Message, error) {
	conn, err := c.dial(ctx, "udp", server)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	reportUnreachable(conn)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(packed); err != nil {
		return dnsmessage.Message{}, err
	}
	buf := make([]byte, 65535)
	ignored := 0
	for {
		n, err := conn.Read(buf)
		if err != nil {
			err = unreachable(err)
			if ignored > 0 {
				return dnsmessage.Message{}, fmt.Errorf("%s (ignored %d reply(ies) that did not answer this question)", ShortError(err), ignored)
			}
			return dnsmessage.Message{}, err
		}
		var reply dnsmessage.Message
		if reply.Unpack(buf[:n]) != nil || answers(req, reply) != nil {
			ignored++
			continue
		}
		return reply, nil
	}
}

// tcpExchange is the same over TCP, which needs no forgery check (a stranger's
// packets cannot join a stream from the server), so a wrong reply is an error,
// not something to wait past.
func (c *Client) tcpExchange(ctx context.Context, server netip.AddrPort, req dnsmessage.Message, packed []byte, timeout time.Duration) (dnsmessage.Message, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.dial(dctx, "tcp", server)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if len(packed) > 0xffff {
		return dnsmessage.Message{}, fmt.Errorf("dns: a %d-byte query is longer than the 65535 bytes TCP's length prefix can say", len(packed))
	}
	frame := make([]byte, 2, 2+len(packed))
	binary.BigEndian.PutUint16(frame, uint16(len(packed))) //nolint:gosec // G115: at most 65535, checked above
	if _, err := conn.Write(append(frame, packed...)); err != nil {
		return dnsmessage.Message{}, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return dnsmessage.Message{}, err
	}
	body := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return dnsmessage.Message{}, err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(body); err != nil {
		return dnsmessage.Message{}, fmt.Errorf("malformed reply: %w", err)
	}
	if err := answers(req, reply); err != nil {
		return dnsmessage.Message{}, fmt.Errorf("the reply does not answer the question: %w", err)
	}
	return reply, nil
}

// Err says why the answer does not hold a record of the type asked for: nil
// when its answer section has at least one. Otherwise it is an [*RCodeError]
// when the response code is not NOERROR (NXDOMAIN, SERVFAIL, REFUSED, ...), or
// a [*NoRecordsError] when the name exists without records of that type
// (Alias set when the answer held a CNAME, but nothing of the type at its
// end). Use errors.As to tell them apart.
func (a *Answer) Err() error {
	if a.Msg.RCode != dnsmessage.RCodeSuccess {
		return &RCodeError{RCode: a.Msg.RCode, Name: a.Name}
	}
	alias := false
	for _, r := range a.Msg.Answers {
		if r.Header.Type == a.Type {
			return nil
		}
		if r.Header.Type == dnsmessage.TypeCNAME {
			alias = true
		}
	}
	return &NoRecordsError{Name: a.Name, Type: a.Type, Alias: alias}
}

// RCodeError is [Answer.Err] when the server answered with an error code:
// NXDOMAIN (the name does not exist), SERVFAIL, REFUSED and the rest. Name is
// the name asked for.
type RCodeError struct {
	RCode dnsmessage.RCode
	Name  string
}

// Error says what the code means, as in "no such domain (NXDOMAIN):
// nope.example.com. does not exist" or "the server refused to answer
// (REFUSED)".
func (e *RCodeError) Error() string {
	switch e.RCode {
	case dnsmessage.RCodeNameError:
		return "no such domain (NXDOMAIN): " + e.Name + " does not exist"
	case dnsmessage.RCodeServerFailure:
		return "the server failed to answer (SERVFAIL)"
	case dnsmessage.RCodeRefused:
		return "the server refused to answer (REFUSED)"
	}
	return "the server answered with " + RCodeName(e.RCode)
}

// NoRecordsError is [Answer.Err] when the name exists but has no records of the
// type asked for (NOERROR with an empty answer section, "NODATA").
type NoRecordsError struct {
	Name  string
	Type  Type
	Alias bool // the name is an alias (CNAME) whose target has none
}

// Error names the type and the name, as in "no MX records: www.example.com.
// exists but has none of this type".
func (e *NoRecordsError) Error() string {
	if e.Alias {
		return "no " + TypeName(e.Type) + " records: " + e.Name + " is an alias (CNAME) whose target has none"
	}
	return "no " + TypeName(e.Type) + " records: " + e.Name + " exists but has none of this type"
}

// ShortError is the cause of a network error without the "read udp
// 192.168.1.5:54966->192.0.2.55:53:" Go puts in front of it, for a message that
// already names the server: "i/o timeout", "connection refused". An error that
// is not a *net.OpError is returned as its Error text. err must not be nil.
func ShortError(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		msg := op.Err.Error()
		for _, prefix := range []string{"read: ", "write: ", "connect: ", "dial: "} {
			msg = strings.TrimPrefix(msg, prefix)
		}
		return msg
	}
	return err.Error()
}
