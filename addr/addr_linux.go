//go:build linux

package addr

import (
	"errors"
	"net/netip"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/netlink"
)

const (
	ifaFlags = 8  // IFA_FLAGS
	ifaProto = 11 // IFA_PROTO, upstream since Linux 6.1
)

func ifaddrmsg(a netip.Addr, bits, index int) []byte {
	b := make([]byte, syscall.SizeofIfAddrmsg)
	b[0] = syscall.AF_INET6
	if a.Is4() {
		b[0] = syscall.AF_INET
	}
	b[1] = uint8(bits)
	netlink.Native.PutUint32(b[4:8], uint32(index))
	return b
}

// body is an RTM_NEWADDR request's body; lifetime 0 is forever.
func body(index int, p netip.Prefix, o Options, lifetime time.Duration) []byte {
	a := p.Addr().Unmap().WithZone("")
	b := ifaddrmsg(a, p.Bits(), index)
	if a.Is4() {
		b = netlink.AppendAttr(b, syscall.IFA_LOCAL, a.AsSlice())
		if o.Label != "" {
			b = netlink.AppendAttr(b, syscall.IFA_LABEL, netlink.CString(o.Label))
		}
	}
	b = netlink.AppendAttr(b, syscall.IFA_ADDRESS, a.AsSlice())
	if o.Flags != 0 {
		b = netlink.AppendAttr(b, ifaFlags, netlink.U32(o.Flags))
		b[2] = uint8(o.Flags) // ifa_flags, for kernels that read only that
	}
	if o.Proto != 0 {
		b = netlink.AppendAttr(b, ifaProto, []byte{o.Proto})
	}
	if lifetime > 0 {
		// struct ifa_cacheinfo: preferred and valid lifetimes, in seconds; the
		// kernel fills in the timestamps.
		secs := uint32(lifetime / time.Second)
		ci := make([]byte, 16)
		netlink.Native.PutUint32(ci[0:4], secs)
		netlink.Native.PutUint32(ci[4:8], secs)
		b = netlink.AppendAttr(b, syscall.IFA_CACHEINFO, ci)
	}
	return b
}

var errShortLease = errors.New("addr: a lease is a second or more")

// AddAsRoot adds an address to the interface, failing (syscall.EEXIST) if it is
// there already. It is kept until removed.
// It needs root (CAP_NET_ADMIN).
func AddAsRoot(index int, p netip.Prefix, o Options) error {
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWADDR, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: body(index, p, o, 0)})
	return err
}

const putFlags = netlink.FlagAck | netlink.FlagCreate | netlink.FlagReplace

// PutAsRoot adds an address, or replaces the one there, with a lifetime: the kernel
// removes it by itself once lifetime has passed, unless PutAsRoot is called again
// first - a lease, renewed. lifetime is whole seconds, one or more. IPv4
// addresses have had lifetimes since Linux 3.9.
// It needs root (CAP_NET_ADMIN).
func PutAsRoot(index int, p netip.Prefix, o Options, lifetime time.Duration) error {
	if lifetime < time.Second {
		return errShortLease
	}
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWADDR, Flags: putFlags, Body: body(index, p, o, lifetime)})
	return err
}

// PutAllAsRoot puts many addresses as PutAsRoot does, on one socket - a window of requests
// sent, then their answers read - so renewing thousands of leases every few
// seconds opens no socket for each. It returns the error of each address that
// failed; the second result is an error that stopped it.
// It needs root (CAP_NET_ADMIN).
func PutAllAsRoot(leases []Lease, lifetime time.Duration) (map[netip.Addr]error, error) {
	failed := map[netip.Addr]error{}
	if len(leases) == 0 {
		return failed, nil
	}
	if lifetime < time.Second {
		return failed, errShortLease
	}
	reqs := make([]netlink.Request, len(leases))
	for i, l := range leases {
		reqs[i] = netlink.Request{Type: syscall.RTM_NEWADDR, Flags: putFlags, Body: body(l.Index, l.Prefix, l.Options, lifetime)}
	}
	c, err := netlink.Dial(netlink.Route)
	if err != nil {
		return failed, err
	}
	defer func() { _ = c.Close() }()
	errs, err := c.Pipeline(reqs, 32)
	for i, e := range errs {
		if e != nil {
			failed[leases[i].Prefix.Addr()] = e
		}
	}
	return failed, err
}

// DeleteAsRoot removes an address from the interface (syscall.EADDRNOTAVAIL if it
// is not there).
// It needs root (CAP_NET_ADMIN).
func DeleteAsRoot(index int, p netip.Prefix) error {
	a := p.Addr().Unmap().WithZone("")
	b := ifaddrmsg(a, p.Bits(), index)
	if a.Is4() {
		b = netlink.AppendAttr(b, syscall.IFA_LOCAL, a.AsSlice())
	}
	b = netlink.AppendAttr(b, syscall.IFA_ADDRESS, a.AsSlice())
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELADDR, Flags: netlink.FlagAck, Body: b})
	return err
}

// List returns every address of every interface, with what the kernel says of
// each: label, protocol, flags and the lifetime left.
func List() ([]Addr, error) {
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_GETADDR, Flags: netlink.FlagDump, Body: make([]byte, syscall.SizeofIfAddrmsg)})
	if err != nil {
		return nil, err
	}
	var out []Addr
	for _, m := range msgs {
		if a, ok := parse(m); ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// parse decodes one RTM_NEWADDR message.
func parse(m netlink.Message) (Addr, bool) {
	if m.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
		return Addr{}, false
	}
	d := m.Data
	fam, bits := d[0], int(d[1])
	a := Addr{Index: int(netlink.Native.Uint32(d[4:8])), Flags: uint32(d[2])}
	var local, address []byte
	for _, at := range netlink.ParseAttrs(d[syscall.SizeofIfAddrmsg:]) {
		switch at.Type {
		case syscall.IFA_LOCAL:
			local = at.Data
		case syscall.IFA_ADDRESS:
			address = at.Data
		case syscall.IFA_LABEL:
			a.Label = netlink.String(at.Data)
		case ifaFlags:
			if len(at.Data) >= 4 {
				a.Flags = netlink.Native.Uint32(at.Data)
			}
		case ifaProto:
			if len(at.Data) >= 1 {
				a.Proto, a.HasProto = at.Data[0], true
			}
		case syscall.IFA_CACHEINFO:
			if len(at.Data) >= 8 {
				if v := netlink.Native.Uint32(at.Data[4:8]); v != 0xffffffff {
					a.Lifetime = time.Duration(v) * time.Second
				}
			}
		}
	}
	raw := address
	if fam == syscall.AF_INET && local != nil {
		raw = local
	}
	ip, ok := netip.AddrFromSlice(raw)
	if !ok {
		return Addr{}, false
	}
	a.Prefix = netip.PrefixFrom(ip.Unmap(), bits)
	return a, true
}
