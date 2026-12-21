//go:build freebsd || netbsd || openbsd

package iface

import (
	"syscall"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// The size of ifmediareq must be the one SIOCGIFMEDIA encodes in bits 16-28,
// or one of these two arrays has a negative length and the build fails.
var (
	_ [unsafe.Sizeof(ifmediareq{}) - unix.SIOCGIFMEDIA>>16&0x1fff]byte
	_ [unix.SIOCGIFMEDIA>>16&0x1fff - unsafe.Sizeof(ifmediareq{})]byte
)

// From net/if_types.h, the same on the three systems.
const (
	iftEther = 0x06
	iftLoop  = 0x18
)

// kinds sets each link's Kind from the interface types in the kernel's
// interface list (one sysctl) and, for an Ethernet-type interface, its media,
// which tells wired Ethernet from Wi-Fi: both are IFT_ETHER. Any user may ask;
// what fails leaves "".
func kinds(links []Link) {
	rib, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeInterface, 0)
	if err != nil {
		return
	}
	msgs, err := route.ParseRIB(route.RIBTypeInterface, rib)
	if err != nil {
		return
	}
	types := map[int]int{}
	for _, m := range msgs {
		if im, ok := m.(*route.InterfaceMessage); ok {
			for _, s := range im.Sys() {
				if mt, ok := s.(*route.InterfaceMetrics); ok {
					types[im.Index] = mt.Type
				}
			}
		}
	}
	fd := -1
	defer func() {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}()
	for i := range links {
		t, ok := types[links[i].Index]
		if !ok {
			continue
		}
		switch t {
		case iftLoop:
			links[i].Kind = "loopback"
		case iftEther:
			if fd < 0 {
				if fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0); err != nil {
					return
				}
			}
			if wiredEthernet(fd, links[i].Name) {
				links[i].Kind = "ethernet"
			}
		default:
			links[i].Kind = otherKinds[t]
		}
	}
}

// wiredEthernet is whether SIOCGIFMEDIA says the interface's media is
// Ethernet (IFM_ETHER), not Wi-Fi or another.
func wiredEthernet(fd int, name string) bool {
	var r ifmediareq
	copy(r.name[:len(r.name)-1], name)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCGIFMEDIA), uintptr(unsafe.Pointer(&r))); e != 0 { //nolint:gosec // G103: the kernel fills r, as ifconfig's does
		return false
	}
	return r.current&ifmNMask == ifmEther
}
