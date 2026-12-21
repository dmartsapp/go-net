package iface

// ifmediareq is struct ifmediareq of net/if_media.h, with OpenBSD's 64-bit
// media words; its size is the one encoded in SIOCGIFMEDIA, checked when the
// package is built (kind_bsd.go).
type ifmediareq struct {
	name    [16]byte
	current uint64
	mask    uint64
	status  uint64
	active  uint64
	count   int32
	ulist   uintptr
}

// IFM_NMASK and IFM_ETHER.
const (
	ifmNMask = 0xff00
	ifmEther = 0x100
)

// otherKinds are the other types seen on OpenBSD: IFT_ENC (enc0, IPsec) and
// IFT_PFLOG (pflog0, pf's log).
var otherKinds = map[int]string{0xf4: "enc", 0xf5: "pflog"}
