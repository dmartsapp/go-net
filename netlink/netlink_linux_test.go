//go:build linux

package netlink

import (
	"errors"
	"net"
	"syscall"
	"testing"
)

func ifinfomsg(index int) []byte {
	b := make([]byte, syscall.SizeofIfInfomsg)
	Native.PutUint32(b[4:8], uint32(int32(index)))
	return b
}

// Any user may dump the links; the dump holds the loopback interface.
func TestExecuteDumpsTheLinks(t *testing.T) {
	msgs, err := Execute(Route, Request{Type: syscall.RTM_GETLINK, Flags: FlagDump, Body: ifinfomsg(0)})
	if err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no lo here")
	}
	found := false
	for _, m := range msgs {
		if m.Type == syscall.RTM_NEWLINK && len(m.Data) >= syscall.SizeofIfInfomsg && int(int32(Native.Uint32(m.Data[4:8]))) == lo.Index {
			for _, a := range ParseAttrs(m.Data[syscall.SizeofIfInfomsg:]) {
				if a.Type == syscall.IFLA_IFNAME && String(a.Data) == "lo" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Errorf("lo is not in the dump of %d links", len(msgs))
	}
}

// One object asked for, without a dump: its message, then done.
func TestExecuteGetsOneObject(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no lo here")
	}
	msgs, err := Execute(Route, Request{Type: syscall.RTM_GETLINK, Body: ifinfomsg(lo.Index)})
	if err != nil || len(msgs) != 1 {
		t.Fatalf("%d messages, %v", len(msgs), err)
	}
	if _, err := Execute(Route, Request{Type: syscall.RTM_GETLINK, Body: ifinfomsg(1 << 30)}); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("a link that is not there: %v, want ENODEV", err)
	}
}

func TestPipelineSaysWhichFailed(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no lo here")
	}
	c, err := Dial(Route)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var reqs []Request
	for i := range 70 { // more than two windows
		idx := lo.Index
		if i == 40 {
			idx = 1 << 30
		}
		reqs = append(reqs, Request{Type: syscall.RTM_GETLINK, Body: ifinfomsg(idx)})
	}
	errs, err := c.Pipeline(reqs, 32)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range errs {
		if (i == 40) != (e != nil) {
			t.Errorf("request %d: %v", i, e)
		}
	}
}

// The controller itself is a generic netlink family any user may look up.
func TestGenlFamily(t *testing.T) {
	g, err := GenlFamily("nlctrl", 2)
	if err != nil || g.ID != genlIDCtrl {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := GenlFamily("no-such-family", 1); err == nil {
		t.Error("a family that is not there")
	}
}
