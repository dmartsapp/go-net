//go:build linux

package addr

import (
	"errors"
	"fmt"
	"net"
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
	b[1] = uint8(bits)                              //nolint:gosec // G115: a prefix length, 0 to 128
	netlink.Native.PutUint32(b[4:8], uint32(index)) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
	return b
}

// errNotHere is what deleting an address that is not there gives.
var errNotHere error = syscall.EADDRNOTAVAIL

// body is an RTM_NEWADDR request's body; lifetime 0 is forever.
func body(index int, ifname string, p netip.Prefix, o settings, lifetime time.Duration) []byte {
	a := p.Addr().Unmap().WithZone("")
	b := ifaddrmsg(a, p.Bits(), index)
	if a.Is4() {
		b = netlink.AppendAttr(b, syscall.IFA_LOCAL, a.AsSlice())
		if l := o.labelOn(ifname); l != "" {
			b = netlink.AppendAttr(b, syscall.IFA_LABEL, netlink.CString(l))
		}
	}
	b = netlink.AppendAttr(b, syscall.IFA_ADDRESS, a.AsSlice())
	if o.flags != 0 {
		b = netlink.AppendAttr(b, ifaFlags, netlink.U32(o.flags))
		b[2] = uint8(o.flags) //nolint:gosec // G115: ifa_flags, the low 8 bits, for kernels that read only that
	}
	if o.proto != 0 {
		b = netlink.AppendAttr(b, ifaProto, []byte{o.proto})
	}
	if lifetime > 0 {
		// struct ifa_cacheinfo: preferred and valid lifetimes, in seconds; the
		// kernel fills in the timestamps.
		secs := uint32(lifetime / time.Second) //nolint:gosec // G115: PutAsRoot and PutAllAsRoot refuse more than maxLease
		ci := make([]byte, 16)
		netlink.Native.PutUint32(ci[0:4], secs)
		netlink.Native.PutUint32(ci[4:8], secs)
		b = netlink.AppendAttr(b, syscall.IFA_CACHEINFO, ci)
	}
	return b
}

// maxLease is the longest lifetime PutAsRoot takes, in seconds: the kernel
// reads 0xffffffff as forever.
const maxLease = 4294967294

var (
	errShortLease = errors.New("addr: a lease is a second or more")
	errLongLease  = errors.New("addr: a lease is at most 4294967294 seconds (about 136 years)")
	errNoPrefix   = errors.New("addr: an address that is not set")
)

func byName(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("addr: %w", err)
	}
	return ifc.Index, nil
}

// requests are the RTM_NEWADDR requests for ps, each on the interface pick
// finds - from one listing of the addresses.
func requests(ps []netip.Prefix, o settings, lifetime time.Duration, flags uint16) ([]netlink.Request, []error, error) {
	list, err := List()
	if err != nil {
		return nil, nil, err
	}
	reqs := make([]netlink.Request, len(ps))
	errs := make([]error, len(ps))
	for i, p := range ps {
		if !p.IsValid() {
			errs[i] = errNoPrefix
			continue
		}
		index, err := pick(list, p.Addr(), o.on, byName)
		if err != nil {
			errs[i] = err
			continue
		}
		name := ""
		if ifc, err := net.InterfaceByIndex(index); err == nil {
			name = ifc.Name
		}
		reqs[i] = netlink.Request{Type: syscall.RTM_NEWADDR, Flags: flags, Body: body(index, name, p, o, lifetime)}
	}
	return reqs, errs, nil
}

func one(p netip.Prefix, opts []Option, lifetime time.Duration, flags uint16) error {
	reqs, errs, err := requests([]netip.Prefix{p}, options(opts), lifetime, flags)
	if err != nil {
		return err
	}
	if errs[0] != nil {
		return errs[0]
	}
	_, err = netlink.Execute(netlink.Route, reqs[0])
	return err
}

// AddAsRoot adds the address p.Addr() with network length p.Bits() (so
// 192.0.2.10/24 also gives the kernel's route to 192.0.2.0/24; use /32 or
// /128 for an address alone), kept until removed. It fails with
// syscall.EEXIST if the interface has the address already. [On], [Label],
// [Proto] and [NoDAD] are optional. The interface is chosen as [On] describes; when none can be, the error says
// so before anything is sent.
//
// An invalid p fails before anything is sent. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func AddAsRoot(p netip.Prefix, opts ...Option) error {
	return one(p, opts, 0, netlink.FlagAck|netlink.FlagCreate|netlink.FlagExcl)
}

const putFlags = netlink.FlagAck | netlink.FlagCreate | netlink.FlagReplace

// PutAsRoot adds an address, or replaces the one there, with a lifetime: the
// kernel removes it by itself once lifetime has passed, unless PutAsRoot is
// called again first - a lease, renewed. Renew well inside the lifetime (every
// third of it, say), so one late renewal does not drop the address.
//
// lifetime is counted in whole seconds, rounded down: at least 1 second (a
// shorter one fails before anything is sent), at most 4294967294 seconds
// (about 136 years). Both the valid and the preferred lifetime are set to it.
// IPv4 addresses have had lifetimes since Linux 3.9.
//
// Options and the choice of interface are as for [AddAsRoot]. The kernel
// tells addresses apart by address and network length, so putting
// 192.0.2.10/28 where 192.0.2.10/32 is adds a second address beside it. It
// needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func PutAsRoot(p netip.Prefix, lifetime time.Duration, opts ...Option) error {
	if lifetime < time.Second {
		return errShortLease
	}
	if lifetime/time.Second > maxLease {
		return errLongLease
	}
	return one(p, opts, lifetime, putFlags)
}

// PutAllAsRoot puts many addresses as [PutAsRoot] does, with the same lifetime
// and options, on one socket: 32 requests sent, then their answers read, and
// so on, so renewing thousands of leases every few seconds opens no socket for
// each. The addresses are listed once, at the start, to choose interfaces.
//
// The map holds the error of each address that failed, keyed by p.Addr() (an
// address given twice appears once); it is empty, never nil, when all
// worked. One address failing does not stop the others. The second result is
// an error that stopped the whole call: a lifetime under a second (nothing
// sent), the address listing failing, or the socket failing part way, after
// which the addresses not yet answered are missing from the map though their
// outcome is unknown. An empty ps does nothing. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func PutAllAsRoot(ps []netip.Prefix, lifetime time.Duration, opts ...Option) (map[netip.Addr]error, error) {
	failed := map[netip.Addr]error{}
	if len(ps) == 0 {
		return failed, nil
	}
	if lifetime < time.Second {
		return failed, errShortLease
	}
	if lifetime/time.Second > maxLease {
		return failed, errLongLease
	}
	reqs, errs, err := requests(ps, options(opts), lifetime, putFlags)
	if err != nil {
		return failed, err
	}
	var send []netlink.Request
	var sent []netip.Prefix
	for i, p := range ps {
		if errs[i] != nil {
			failed[p.Addr()] = errs[i]
			continue
		}
		send, sent = append(send, reqs[i]), append(sent, p)
	}
	if len(send) == 0 {
		return failed, nil
	}
	c, err := netlink.Dial(netlink.Route)
	if err != nil {
		return failed, err
	}
	defer func() { _ = c.Close() }()
	perr, err := c.Pipeline(send, 32)
	for i, e := range perr {
		if e != nil {
			failed[sent[i].Addr()] = e
		}
	}
	return failed, err
}

// DeleteAsRoot removes the address a, whatever its network length, from the
// interface that has it; [On] says which when more than one does, and a
// link-local address's zone does too. Only On applies; the other options are
// ignored.
//
// It fails with an error that wraps syscall.EADDRNOTAVAIL if no interface (or
// not the one named) has it, and with an error that says so if several have
// it and On is not given; both before anything is sent. An invalid a fails
// too. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func DeleteAsRoot(a netip.Addr, opts ...Option) error {
	if !a.IsValid() {
		return errNoPrefix
	}
	list, err := List()
	if err != nil {
		return err
	}
	x, err := held(list, a, options(opts).on)
	if err != nil {
		return err
	}
	ip := x.Prefix.Addr().WithZone("")
	b := ifaddrmsg(ip, x.Prefix.Bits(), x.Index)
	if ip.Is4() {
		b = netlink.AppendAttr(b, syscall.IFA_LOCAL, ip.AsSlice())
	}
	b = netlink.AppendAttr(b, syscall.IFA_ADDRESS, ip.AsSlice())
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELADDR, Flags: netlink.FlagAck, Body: b})
	return err
}

// List returns every address of every interface in the network namespace,
// with what the kernel says of each: label, protocol, flags and the lifetime
// left. It needs no privilege. The order is the kernel's: by family, then by
// interface.
func List() ([]Addr, error) {
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_GETADDR, Flags: netlink.FlagDump, Body: make([]byte, syscall.SizeofIfAddrmsg)})
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	if ifcs, err := net.Interfaces(); err == nil {
		for _, i := range ifcs {
			names[i.Index] = i.Name
		}
	}
	var out []Addr
	for _, m := range msgs {
		if a, ok := parse(m); ok {
			a.Interface = names[a.Index]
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
