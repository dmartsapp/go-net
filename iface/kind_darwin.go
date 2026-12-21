package iface

import (
	"syscall"
	"unsafe"
)

// ifreqType is struct ifreq with its ifru_type member, as SIOCGIFTYPE fills
// it: the interface's type (IFT_*), family (IFNET_FAMILY_*) and subfamily
// (IFNET_SUBFAMILY_*), what macOS's ifconfig -v prints as "type:".
type ifreqType struct {
	name      [16]byte
	ift       uint32
	family    uint32
	subfamily uint32
	_         uint32
}

// siocgiftype is SIOCGIFTYPE, _IOWR('i', 159, struct ifreq).
const siocgiftype = 0xc020699f

// The size of ifreqType must be the one siocgiftype encodes, or one of these
// arrays has a negative length and the build fails.
var (
	_ [unsafe.Sizeof(ifreqType{}) - siocgiftype>>16&0x1fff]byte
	_ [siocgiftype>>16&0x1fff - unsafe.Sizeof(ifreqType{})]byte
)

// From xnu's net/if_types.h and kpi_interface.h: the values seen on a Mac.
const (
	iftEther         = 6
	iftBridge        = 209
	familyLoopback   = 1
	familyEthernet   = 2
	familyGIF        = 10
	familySTF        = 12
	familyUTUN       = 17
	subfamilyNone    = 0
	subfamilyUSB     = 1
	subfamilyWiFi    = 3
	subfamilyThunder = 4
	subfamilyVMNet   = 9
)

// kinds sets each link's Kind from SIOCGIFTYPE, as any user may ask; an
// interface it fails for keeps "".
func kinds(links []Link) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return
	}
	defer func() { _ = syscall.Close(fd) }()
	for i := range links {
		var r ifreqType
		copy(r.name[:len(r.name)-1], links[i].Name)
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocgiftype, uintptr(unsafe.Pointer(&r))); e != 0 { //nolint:gosec // G103: the kernel fills r, as ifconfig's does
			continue
		}
		links[i].Kind = darwinKind(r.ift, r.family, r.subfamily)
	}
}

func darwinKind(ift, family, subfamily uint32) string {
	switch {
	case family == familyLoopback:
		return "loopback"
	case ift == iftBridge:
		return "bridge"
	case family == familyGIF:
		return "gif"
	case family == familySTF:
		return "stf"
	case family == familyUTUN:
		return "utun"
	case family == familyEthernet && ift == iftEther:
		switch subfamily {
		case subfamilyWiFi:
			return "wifi"
		case subfamilyThunder:
			return "thunderbolt"
		case subfamilyNone, subfamilyUSB, subfamilyVMNet:
			return "ethernet"
		}
	}
	return ""
}
