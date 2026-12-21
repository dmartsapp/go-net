//go:build freebsd || netbsd

package iface

// ifmediareq is struct ifmediareq of net/if_media.h, with 32-bit media
// words; its size is the one encoded in SIOCGIFMEDIA, checked when the
// package is built (kind_bsd.go).
type ifmediareq struct {
	name    [16]byte
	current int32
	mask    int32
	status  int32
	active  int32
	count   int32
	ulist   uintptr
}

// IFM_NMASK and IFM_ETHER.
const (
	ifmNMask = 0xe0
	ifmEther = 0x20
)

// otherKinds are the other types seen on these systems: none yet.
var otherKinds = map[int]string{}
