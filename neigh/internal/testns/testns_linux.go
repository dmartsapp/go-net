//go:build linux

// Package testns runs a test in a network namespace of its own, with the
// interfaces and addresses it needs.
package testns

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/dmartsapp/go-net/netlink"
)

// Enter puts the calling goroutine in a new network namespace for the rest of
// the test, or skips the test when the process may not make one: it needs root,
// or root in a user namespace (unshare -r -n go test). The goroutine must make
// its kernel calls itself: other goroutines stay in this machine's network.
func Enter(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root, or root in a user namespace (unshare -r -n go test ./...)")
	}
	runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatalf("a network namespace: %v", err)
	}
}

// Dummy creates a dummy interface called name, up - with ARP unless noARP - and
// returns it.
func Dummy(t *testing.T, name string, noARP bool) *net.Interface {
	t.Helper()
	flags := uint32(syscall.IFF_UP)
	if noARP {
		flags |= syscall.IFF_NOARP
	}
	b := make([]byte, syscall.SizeofIfInfomsg)
	netlink.Native.PutUint32(b[8:12], flags)
	netlink.Native.PutUint32(b[12:16], flags)
	b = netlink.AppendAttr(b, syscall.IFLA_IFNAME, netlink.CString(name))
	b = netlink.AppendNested(b, syscall.IFLA_LINKINFO, netlink.AppendAttr(nil, 1, []byte("dummy"))) // IFLA_INFO_KIND
	if _, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b}); err != nil {
		t.Fatalf("a dummy interface %s: %v", name, err)
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return ifc
}

// Veth creates a veth pair, both ends up with ARP, and returns them.
func Veth(t *testing.T, a, b string) (*net.Interface, *net.Interface) {
	t.Helper()
	msg := func(name string, up bool) []byte {
		m := make([]byte, syscall.SizeofIfInfomsg)
		if up {
			netlink.Native.PutUint32(m[8:12], syscall.IFF_UP)
			netlink.Native.PutUint32(m[12:16], syscall.IFF_UP)
		}
		return netlink.AppendAttr(m, syscall.IFLA_IFNAME, netlink.CString(name))
	}
	info := netlink.AppendAttr(nil, 1, []byte("veth"))                                // IFLA_INFO_KIND
	info = netlink.AppendNested(info, 2, netlink.AppendNested(nil, 1, msg(b, false))) // IFLA_INFO_DATA, VETH_INFO_PEER
	body := netlink.AppendNested(msg(a, true), syscall.IFLA_LINKINFO, info)
	if _, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: body}); err != nil {
		t.Fatalf("a veth pair %s/%s: %v", a, b, err)
	}
	ia, err := net.InterfaceByName(a)
	if err != nil {
		t.Fatal(err)
	}
	ib, err := net.InterfaceByName(b)
	if err != nil {
		t.Fatal(err)
	}
	// The peer comes up once the pair is joined: a veth will not come up
	// without its peer.
	up := make([]byte, syscall.SizeofIfInfomsg)
	netlink.Native.PutUint32(up[4:8], uint32(ib.Index))
	netlink.Native.PutUint32(up[8:12], syscall.IFF_UP)
	netlink.Native.PutUint32(up[12:16], syscall.IFF_UP)
	if _, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck, Body: up}); err != nil {
		t.Fatalf("bringing %s up: %v", b, err)
	}
	ib, _ = net.InterfaceByName(b)
	return ia, ib
}

// Addr puts p on the interface, without duplicate address detection.
func Addr(t *testing.T, index int, p netip.Prefix) {
	t.Helper()
	b := make([]byte, syscall.SizeofIfAddrmsg)
	b[0] = syscall.AF_INET6
	if p.Addr().Is4() {
		b[0] = syscall.AF_INET
	}
	b[1] = byte(p.Bits())
	b[2] = 0x02 // IFA_F_NODAD
	netlink.Native.PutUint32(b[4:8], uint32(index))
	b = netlink.AppendAttr(b, syscall.IFA_LOCAL, p.Addr().AsSlice())
	b = netlink.AppendAttr(b, syscall.IFA_ADDRESS, p.Addr().AsSlice())
	if _, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWADDR, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b}); err != nil {
		t.Fatalf("address %v: %v", p, err)
	}
}

// Other is a second network namespace, held by a goroutine on a thread of its
// own; Do runs a function there.
type Other struct {
	do chan func()
	fd int // the namespace, open: for moving an interface in
}

// NewOther makes a second network namespace for the rest of the test.
func NewOther(t *testing.T) *Other {
	t.Helper()
	o := &Other{do: make(chan func())}
	ready := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			ready <- err
			return
		}
		fd, err := syscall.Open("/proc/thread-self/ns/net", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			ready <- err
			return
		}
		o.fd = fd
		ready <- nil
		for f := range o.do {
			f()
		}
		_ = syscall.Close(fd)
	}()
	if err := <-ready; err != nil {
		t.Fatalf("a second network namespace: %v", err)
	}
	t.Cleanup(func() { close(o.do) })
	return o
}

// Do runs f in the other namespace and waits for it.
func (o *Other) Do(f func()) {
	done := make(chan struct{})
	o.do <- func() { defer close(done); f() }
	<-done
}

// VethTo creates a veth pair, a here and b in the other namespace, both up
// with ARP, and puts the prefixes on them. It returns a, and b as the other
// namespace sees it.
func VethTo(t *testing.T, o *Other, a, b string, onA, onB []netip.Prefix) (*net.Interface, *net.Interface) {
	t.Helper()
	peer := make([]byte, syscall.SizeofIfInfomsg)
	peer = netlink.AppendAttr(peer, syscall.IFLA_IFNAME, netlink.CString(b))
	peer = netlink.AppendAttr(peer, 28, netlink.U32(uint32(o.fd))) // IFLA_NET_NS_FD
	info := netlink.AppendAttr(nil, 1, []byte("veth"))             // IFLA_INFO_KIND
	info = netlink.AppendNested(info, 2, netlink.AppendNested(nil, 1, peer))
	body := make([]byte, syscall.SizeofIfInfomsg)
	body = netlink.AppendAttr(body, syscall.IFLA_IFNAME, netlink.CString(a))
	body = netlink.AppendNested(body, syscall.IFLA_LINKINFO, info)
	if _, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: body}); err != nil {
		t.Fatalf("a veth pair %s/%s: %v", a, b, err)
	}
	ia, err := net.InterfaceByName(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := setUp(ia.Index); err != nil {
		t.Fatal(err)
	}
	for _, p := range onA {
		if err := addr(ia.Index, p); err != nil {
			t.Fatalf("address %v: %v", p, err)
		}
	}
	var ib *net.Interface
	var berr error
	o.Do(func() {
		if ib, berr = net.InterfaceByName(b); berr != nil {
			return
		}
		if berr = setUp(ib.Index); berr != nil {
			return
		}
		for _, p := range onB {
			if berr = addr(ib.Index, p); berr != nil {
				return
			}
		}
	})
	if berr != nil {
		t.Fatalf("the peer %s: %v", b, berr)
	}
	ia, _ = net.InterfaceByName(a)
	return ia, ib
}

func setUp(index int) error {
	m := make([]byte, syscall.SizeofIfInfomsg)
	netlink.Native.PutUint32(m[4:8], uint32(index))
	netlink.Native.PutUint32(m[8:12], syscall.IFF_UP)
	netlink.Native.PutUint32(m[12:16], syscall.IFF_UP)
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck, Body: m})
	return err
}

func addr(index int, p netip.Prefix) error {
	b := make([]byte, syscall.SizeofIfAddrmsg)
	b[0] = syscall.AF_INET6
	if p.Addr().Is4() {
		b[0] = syscall.AF_INET
	}
	b[1] = byte(p.Bits())
	b[2] = 0x02 // IFA_F_NODAD
	netlink.Native.PutUint32(b[4:8], uint32(index))
	b = netlink.AppendAttr(b, syscall.IFA_LOCAL, p.Addr().AsSlice())
	b = netlink.AppendAttr(b, syscall.IFA_ADDRESS, p.Addr().AsSlice())
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWADDR, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b})
	return err
}

// IPv6 is whether this kernel has IPv6 (it may be built or booted without).
func IPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}
