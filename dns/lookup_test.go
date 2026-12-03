package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestLookupLiterals(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		host, network string
		want          string // "" means an error
	}{
		{"127.0.0.1", "", "127.0.0.1"},
		{"127.0.0.1", "ip4", "127.0.0.1"},
		{"::1", "ip6", "::1"},
		{"::ffff:192.0.2.1", "ip4", "192.0.2.1"},
		{"fe80::1%lo0", "ip6", "fe80::1%lo0"},
		{"127.0.0.1", "ip6", ""},
		{"::1", "ip4", ""},
	} {
		got, err := Lookup(ctx, c.host, c.network)
		if c.want == "" {
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
				t.Errorf("Lookup(%q, %q) = %v, %v; want a not-found *net.DNSError", c.host, c.network, got, err)
			}
			continue
		}
		if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr(c.want) {
			t.Errorf("Lookup(%q, %q) = %v, %v; want %s", c.host, c.network, got, err, c.want)
		}
	}
}

func TestLookupName(t *testing.T) {
	got, err := Lookup(context.Background(), "localhost", "ip4")
	if err != nil {
		t.Skipf("no localhost here: %v", err)
	}
	if !slices.Contains(got, netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("localhost = %v, want 127.0.0.1 among them", got)
	}
	for _, a := range got {
		if !a.Is4() {
			t.Errorf("ip4 lookup returned %s", a)
		}
	}
}

func TestLookupRespectsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Lookup(ctx, "name.that.needs.a.lookup.example", "ip"); err == nil {
		t.Error("a lookup with a cancelled context succeeded")
	}
	if _, err := Reverse(ctx, netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("a reverse lookup with a cancelled context succeeded")
	}
}

func TestLookupUnknownNetwork(t *testing.T) {
	if _, err := Lookup(context.Background(), "127.0.0.1", "tcp"); err == nil {
		t.Error("network tcp accepted")
	}
}

func TestReverseName(t *testing.T) {
	for _, c := range []struct{ addr, want string }{
		{"192.0.2.1", "1.2.0.192.in-addr.arpa."},
		{"::ffff:192.0.2.1", "1.2.0.192.in-addr.arpa."},
		{"2001:db8::567:89ab", "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."},
	} {
		if got := ReverseName(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("ReverseName(%s) = %s, want %s", c.addr, got, c.want)
		}
	}
}

// The system resolver answers PTR queries for loopback from the hosts file on
// most systems; where it does not, there is nothing to check.
func TestReverseLoopback(t *testing.T) {
	names, err := Reverse(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			t.Skipf("no name for 127.0.0.1 here: %v", err)
		}
		t.Skipf("reverse lookup unavailable here: %v", err)
	}
	if len(names) == 0 {
		t.Error("no names and no error")
	}
	if _, err := Reverse(context.Background(), netip.Addr{}); err == nil {
		t.Error("the zero address was accepted")
	}
}

// With a Source, lookups go through Go's resolver, which asks Source for the
// address to send each query from. (It reads the system's configuration
// itself, so the servers here are the machine's: only the asking is checked.)
func TestResolverSource(t *testing.T) {
	picked := 0
	r := &Resolver{Source: func(dst netip.Addr) (netip.Addr, error) {
		picked++
		return netip.Addr{}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = r.Reverse(ctx, netip.MustParseAddr("192.0.2.1"))
	if picked == 0 {
		t.Skip("Go's resolver did not dial (no DNS configuration here)")
	}
	boom := errors.New("no such interface")
	r = &Resolver{Source: func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, boom }}
	if _, err := r.Lookup(context.Background(), "name.that.needs.a.lookup.example", "ip"); err == nil {
		t.Error("a lookup succeeded although Source failed for every server")
	}
}
