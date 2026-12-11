//go:build linux

// Package testns runs a test in a network namespace of its own.
package testns

import (
	"net"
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

// IPv6 is whether this kernel has IPv6 (it may be built or booted without).
func IPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}
