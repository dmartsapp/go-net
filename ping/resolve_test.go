package ping

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestResolveLiterals(t *testing.T) {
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
		got, err := Resolve(ctx, c.host, c.network)
		if c.want == "" {
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
				t.Errorf("Resolve(%q, %q) = %v, %v; want a not-found *net.DNSError", c.host, c.network, got, err)
			}
			continue
		}
		if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr(c.want) {
			t.Errorf("Resolve(%q, %q) = %v, %v; want %s", c.host, c.network, got, err, c.want)
		}
	}
}

func TestResolveName(t *testing.T) {
	got, err := Resolve(context.Background(), "localhost", "ip4")
	if err != nil {
		t.Skipf("no localhost here: %v", err)
	}
	if !slices.Contains(got, loopback4) {
		t.Errorf("localhost = %v, want 127.0.0.1 among them", got)
	}
	for _, a := range got {
		if !a.Is4() {
			t.Errorf("ip4 lookup returned %s", a)
		}
	}
}

func TestResolveRespectsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Resolve(ctx, "name.that.needs.a.lookup.example", "ip"); err == nil {
		t.Error("a lookup with a cancelled context succeeded")
	}
}

func TestResolveUnknownNetwork(t *testing.T) {
	if _, err := Resolve(context.Background(), "127.0.0.1", "tcp"); err == nil {
		t.Error("network tcp accepted")
	}
}
