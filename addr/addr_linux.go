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
	b[1] = uint8(bits)
	netlink.Native.PutUint32(b[4:8], uint32(index))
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
		b[2] = uint8(o.flags) // ifa_flags, for kernels that read only that
	}
	if o.proto != 0 {
		b = netlink.AppendAttr(b, ifaProto, []byte{o.proto})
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

var (
	errShortLease = errors.New("addr: a lease is a second or more")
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

// AddAsRoot adds an address, failing (syscall.EEXIST) if it is there already.
// It is kept until removed. On and the others are optional.
// It needs root (CAP_NET_ADMIN).
func AddAsRoot(p netip.Prefix, opts ...Option) error {
	return one(p, opts, 0, netlink.FlagAck|netlink.FlagCreate|netlink.FlagExcl)
}

const putFlags = netlink.FlagAck | netlink.FlagCreate | netlink.FlagReplace

// PutAsRoot adds an address, or replaces the one there, with a lifetime: the
// kernel removes it by itself once lifetime has passed, unless PutAsRoot is
// called again first - a lease, renewed. lifetime is whole seconds, one or
// more. IPv4 addresses have had lifetimes since Linux 3.9.
// It needs root (CAP_NET_ADMIN).
func PutAsRoot(p netip.Prefix, lifetime time.Duration, opts ...Option) error {
	if lifetime < time.Second {
		return errShortLease
	}
	return one(p, opts, lifetime, putFlags)
}

// PutAllAsRoot puts many addresses as PutAsRoot does, with the same options,
// on one socket - a window of requests sent, then their answers read - so
// renewing thousands of leases every few seconds opens no socket for each. It
// returns the error of each address that failed; the second result is an
// error that stopped it.
// It needs root (CAP_NET_ADMIN).
func PutAllAsRoot(ps []netip.Prefix, lifetime time.Duration, opts ...Option) (map[netip.Addr]error, error) {
	failed := map[netip.Addr]error{}
	if len(ps) == 0 {
		return failed, nil
	}
	if lifetime < time.Second {
		return failed, errShortLease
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

// DeleteAsRoot removes an address from the interface that has it - On to say
// which, if more than one does. It fails with an error that wraps
// syscall.EADDRNOTAVAIL if none has it.
// It needs root (CAP_NET_ADMIN).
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

// List returns every address of every interface, with what the kernel says of
// each: label, protocol, flags and the lifetime left.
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
