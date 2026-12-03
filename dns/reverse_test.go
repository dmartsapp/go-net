package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ptrServer answers PTR questions from a table of reverse names; any other
// name is NXDOMAIN. alias answers a name with a CNAME to another, as classless
// delegation (RFC 2317) does.
func ptrServer(t *testing.T, names map[string][]string, alias map[string]string) *Client {
	t.Helper()
	f := startFakeDNS(t, func(r request) [][]byte {
		q := strings.ToLower(r.msg.Questions[0].Name.String())
		var answers []resource
		if target, ok := alias[q]; ok {
			answers = append(answers, resource{Header: rrHeader(q, dnsmessage.TypeCNAME, 60), Body: &dnsmessage.CNAMEResource{CNAME: nm(target)}})
			q = target
		}
		list, ok := names[q]
		if !ok && len(answers) == 0 {
			return [][]byte{reply(r, dnsmessage.RCodeNameError, nil, nil)}
		}
		for _, n := range list {
			answers = append(answers, ptrRR(q, n))
		}
		return [][]byte{reply(r, dnsmessage.RCodeSuccess, answers, nil)}
	})
	return &Client{Servers: []netip.AddrPort{f.addr}, Timeout: 2 * time.Second}
}

func TestReverserAsksServers(t *testing.T) {
	c := ptrServer(t, map[string][]string{
		"1.2.0.192.in-addr.arpa.":      {"host.example.", "alias.example."},
		"2.2.0.192.in-addr.arpa.":      nil, // exists, no PTR
		"5.0-63.2.0.192.in-addr.arpa.": {"delegated.example."},
	}, map[string]string{"5.2.0.192.in-addr.arpa.": "5.0-63.2.0.192.in-addr.arpa."})
	r := &Reverser{Client: c}

	got := r.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if got.Err != nil || strings.Join(got.Names, ",") != "host.example.,alias.example." || got.Query != "1.2.0.192.in-addr.arpa." || !got.Server.IsValid() || got.Took <= 0 {
		t.Errorf("192.0.2.1: %+v", got)
	}
	if got := r.Lookup(context.Background(), netip.MustParseAddr("::ffff:192.0.2.5")); got.Err != nil || len(got.Names) != 1 || got.Names[0] != "delegated.example." {
		t.Errorf("through a CNAME: %+v", got)
	}
	var noRecords *NoRecordsError
	if got := r.Lookup(context.Background(), netip.MustParseAddr("192.0.2.2")); !errors.As(got.Err, &noRecords) || got.Names != nil {
		t.Errorf("no PTR: %+v", got)
	}
	var rcode *RCodeError
	if got := r.Lookup(context.Background(), netip.MustParseAddr("192.0.2.9")); !errors.As(got.Err, &rcode) || !strings.Contains(got.String(), "failed after") {
		t.Errorf("NXDOMAIN: %+v", got)
	}
}

func TestReverserRun(t *testing.T) {
	c := ptrServer(t, map[string][]string{"1.2.0.192.in-addr.arpa.": {"host.example."}}, nil)
	var seen []ReverseResult
	r := &Reverser{Client: c, Count: 2, Interval: 30 * time.Millisecond, OnResult: func(res ReverseResult) { seen = append(seen, res) }}
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.9")
	start := time.Now()
	results, err := r.Run(context.Background(), a, b, a)
	if err != nil || len(results) != 4 || len(seen) != 4 {
		t.Fatalf("Run = %d results, %v", len(results), err)
	}
	if time.Since(start) < 3*30*time.Millisecond {
		t.Errorf("4 lookups 30ms apart took %v", time.Since(start))
	}
	for i, want := range []struct {
		addr netip.Addr
		seq  int
		ok   bool
	}{{a, 1, true}, {b, 1, false}, {a, 2, true}, {b, 2, false}} {
		if got := results[i]; got.Addr != want.addr || got.Seq != want.seq || (got.Err == nil) != want.ok {
			t.Errorf("result %d = %v", i, got)
		}
	}
	s := SummarizeReverse(results)
	if s.Lookups != 4 || s.Resolved != 2 || s.Min <= 0 || !strings.HasPrefix(s.String(), "4 lookups, 2 resolved, 2 failed, time") {
		t.Errorf("stats %+v %q", s, s.String())
	}
}

func TestReverserStopsWithItsContext(t *testing.T) {
	silent := startFakeDNS(t, func(request) [][]byte { return nil })
	r := &Reverser{Client: &Client{Servers: []netip.AddrPort{silent.addr}, Timeout: 10 * time.Second}}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	results, err := r.Run(ctx, netip.MustParseAddr("192.0.2.1"))
	if !errors.Is(err, context.Canceled) || len(results) != 0 {
		t.Errorf("Run = %v, %v; want nothing and context.Canceled", results, err)
	}
}

func TestReverserTimeout(t *testing.T) {
	silent := startFakeDNS(t, func(request) [][]byte { return nil })
	r := &Reverser{Client: &Client{Servers: []netip.AddrPort{silent.addr}, Timeout: 10 * time.Second}, Timeout: 200 * time.Millisecond}
	start := time.Now()
	got := r.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if got.Err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("%+v after %v", got, time.Since(start))
	}
}

func TestReverserSystemResolver(t *testing.T) {
	got := (&Reverser{}).Lookup(context.Background(), netip.MustParseAddr("127.0.0.1"))
	var dnsErr *net.DNSError
	if got.Err != nil && !errors.As(got.Err, &dnsErr) {
		t.Errorf("unexpected error: %v", got.Err)
	}
	if got.Err == nil && len(got.Names) == 0 {
		t.Error("no names and no error")
	}
}

func TestReverserRejectsBadInput(t *testing.T) {
	for name, r := range map[string]*Reverser{"negative count": {Count: -1}, "negative timeout": {Timeout: -1}} {
		if _, err := r.Run(context.Background(), netip.MustParseAddr("192.0.2.1")); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := (&Reverser{}).Run(context.Background()); err == nil {
		t.Error("no address accepted")
	}
	if _, err := (&Reverser{}).Run(context.Background(), netip.Addr{}); err == nil {
		t.Error("the zero address accepted")
	}
}
