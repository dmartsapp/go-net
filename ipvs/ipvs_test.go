package ipvs

import (
	"errors"
	"net/netip"
	"runtime"
	"testing"
)

func TestProtocols(t *testing.T) {
	for name, want := range map[string]uint16{"tcp": TCP, "UDP": UDP, "Sctp": SCTP} {
		if n, err := ProtoNumber(name); err != nil || n != want {
			t.Errorf("ProtoNumber(%q) = %d %v", name, n, err)
		}
	}
	if _, err := ProtoNumber("icmp"); err == nil {
		t.Error("icmp is not an IPVS protocol")
	}
	for n, want := range map[uint16]string{TCP: "tcp", UDP: "udp", SCTP: "sctp", 1: "1"} {
		if ProtoName(n) != want {
			t.Errorf("ProtoName(%d) = %q", n, ProtoName(n))
		}
	}
}

func TestKeyMethodRole(t *testing.T) {
	if k := (Service{Addr: netip.MustParseAddr("192.0.2.10"), Protocol: TCP, Port: 80}).Key(); k != "tcp/192.0.2.10:80" {
		t.Errorf("key %q", k)
	}
	if k := (Service{Addr: netip.MustParseAddr("2001:db8::10"), Protocol: UDP, Port: 53}).Key(); k != "udp/[2001:db8::10]:53" {
		t.Errorf("key %q", k)
	}
	for m, want := range map[Method]string{DirectRoute: "route", Tunnel: "tunnel", Masquerade: "masquerade", 9: "method(9)"} {
		if m.String() != want {
			t.Errorf("%d: %q", m, m.String())
		}
	}
	if (Daemon{Master: true}).Role() != "master" || (Daemon{}).Role() != "backup" {
		t.Error("roles")
	}
}

func TestUnsupportedElsewhere(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("supported here")
	}
	if _, err := OpenAsRoot(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Open: %v", err)
	}
	var c Conn
	s := Service{Addr: netip.MustParseAddr("192.0.2.10"), Protocol: TCP, Port: 80}
	d := Dest{Addr: netip.MustParseAddr("10.0.0.1"), Port: 80}
	_, e1 := c.Services()
	_, e2 := c.Dests(s)
	_, e3 := c.Daemons()
	for i, err := range []error{c.AddService(s), c.UpdateService(s), c.DelService(s), c.AddDest(s, d), c.UpdateDest(s, d), c.DelDest(s, d),
		c.Flush(), c.AddDaemon(Daemon{}), c.DelDaemon(true), e1, e2, e3} {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("call %d: %v", i, err)
		}
	}
}

func TestDefaults(t *testing.T) {
	s := Service{Addr: netip.MustParseAddr("::ffff:192.0.2.10"), Port: 80}.norm()
	if s.Protocol != TCP || s.Addr != netip.MustParseAddr("192.0.2.10") || s.Key() != "tcp/192.0.2.10:80" {
		t.Errorf("service %+v %s", s, s.Key())
	}
	d := Dest{Addr: netip.MustParseAddr("10.0.0.21")}
	if a := d.norm(s, true); a.Port != 80 || a.Weight != 1 || a.Forward != DirectRoute {
		t.Errorf("added %+v", a)
	}
	if u := d.norm(s, false); u.Weight != 0 || u.Port != 80 {
		t.Errorf("updated %+v: weight 0 drains", u)
	}
	if k := (Service{Addr: netip.MustParseAddr("192.0.2.10"), Port: 53, Protocol: UDP}).Key(); k != "udp/192.0.2.10:53" {
		t.Error(k)
	}
}
