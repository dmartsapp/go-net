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

// IPv6 is whether this kernel has IPv6 (it may be built or booted without).
func IPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}
