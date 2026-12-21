package iface

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// From ipifcons.h: the values seen on Windows.
const (
	ifTypeEthernet = 6  // IF_TYPE_ETHERNET_CSMACD
	ifTypeLoopback = 24 // IF_TYPE_SOFTWARE_LOOPBACK
)

// kinds sets each link's Kind from the adapters' types, as
// GetAdaptersAddresses reports them; if that fails, every Kind stays "".
func kinds(links []Link) {
	types := map[int]uint32{}
	size := uint32(15000)
	for range 3 {
		b := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0])) //nolint:gosec // G103: the buffer GetAdaptersAddresses fills
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_UNICAST|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, 0, aa, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return
		}
		for ; aa != nil; aa = aa.Next {
			index := aa.IfIndex // as the net package numbers interfaces
			if index == 0 {
				index = aa.Ipv6IfIndex
			}
			types[int(index)] = aa.IfType
		}
		break
	}
	for i := range links {
		switch types[links[i].Index] {
		case ifTypeEthernet:
			links[i].Kind = "ethernet"
		case ifTypeLoopback:
			links[i].Kind = "loopback"
		}
	}
}
