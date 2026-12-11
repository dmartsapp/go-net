// Package addr lists the addresses of this machine's interfaces and, on Linux,
// adds and removes them - including leased addresses, which the kernel removes
// by itself once their lifetime passes unless they are put again first: an
// address a program holds for as long as it is alive, and no longer, even if
// it is killed.
//
// List works as any user, everywhere. The functions that change addresses - and
// only those - end in AsRoot: they need root (CAP_NET_ADMIN), and on other
// systems return an error that wraps errors.ErrUnsupported.
//
//	ifc, _ := net.InterfaceByName("eth0")
//	vip := netip.MustParsePrefix("192.0.2.10/32")
//	for {
//		// Gone 10 s after the last renewal, if this program dies.
//		if err := addr.PutAsRoot(ifc.Index, vip, addr.Options{}, 10*time.Second); err != nil {
//			return err
//		}
//		time.Sleep(3 * time.Second)
//	}
package addr

import (
	"net/netip"
	"time"
)

// NoDAD is IFA_F_NODAD: an IPv6 address usable at once, without duplicate
// address detection first.
const NoDAD = 0x02

// Addr is an address on an interface.
type Addr struct {
	Index    int          // the interface's index
	Prefix   netip.Prefix // the address and its network's length
	Label    string       // Linux: an IPv4 address's label (eth0:vip)
	Proto    uint8        // Linux: who added it (IFA_PROTO), when HasProto
	HasProto bool         // the kernel reported a protocol: it has the field (Linux 6.1+)
	Flags    uint32       // Linux: IFA_F_* flags
	Lifetime time.Duration
	// Lifetime is the valid lifetime left: 0 for an address kept forever.
}

// Options are what an added address carries besides itself.
type Options struct {
	Label string // IPv4 only: the address's label, which must start with the interface's name
	Proto uint8  // a number saying who added it, so a program can find its own (IFA_PROTO)
	Flags uint32 // IFA_F_* flags, such as NoDAD
}

// Lease is one address PutAllAsRoot puts.
type Lease struct {
	Index  int
	Prefix netip.Prefix
	Options
}
