//go:build linux

package route

import (
	"errors"
	"fmt"
	"math"
	"net"
	"syscall"

	"github.com/dmartsapp/go-net/netlink"
)

const (
	rtTableMain    = 254 // RT_TABLE_MAIN
	rtProtoStatic  = 4   // RTPROT_STATIC: set up by hand, as ip route add does
	rtScopeLink    = 253 // RT_SCOPE_LINK: a network reached directly
	rtnUnicast     = 1   // RTN_UNICAST
	rtnUnreachable = 7   // RTN_UNREACHABLE
)

var errNoPrefix = errors.New("route: a route needs a prefix")

func rtmsg(r Route) ([]byte, error) {
	if !r.Prefix.IsValid() {
		return nil, errNoPrefix
	}
	p := r.Prefix.Masked()
	b := make([]byte, syscall.SizeofRtMsg)
	b[0] = syscall.AF_INET6
	if p.Addr().Is4() {
		b[0] = syscall.AF_INET
	}
	b[1] = byte(p.Bits()) //nolint:gosec // G115: a prefix length, 0 to 128
	b[4] = rtTableMain
	b[5] = rtProtoStatic
	b[7] = rtnUnicast
	if r.Reject {
		b[7] = rtnUnreachable
	} else if !r.Gateway.IsValid() {
		b[6] = rtScopeLink
	}
	if p.Bits() > 0 {
		b = netlink.AppendAttr(b, syscall.RTA_DST, p.Addr().AsSlice())
	}
	if r.Reject {
		return b, nil
	}
	name := r.Interface
	if name == "" {
		name = r.Gateway.Zone()
	}
	if name != "" {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		b = netlink.AppendAttr(b, syscall.RTA_OIF, netlink.U32(uint32(ifc.Index))) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
	}
	if r.Gateway.IsValid() {
		gw := r.Gateway.Unmap()
		if gw.Is4() != p.Addr().Is4() {
			return nil, fmt.Errorf("route: gateway %v is not of %v's family", gw, p)
		}
		b = netlink.AppendAttr(b, syscall.RTA_GATEWAY, gw.AsSlice())
	}
	if r.HasMetric || r.Metric != 0 {
		if r.Metric < 0 || int64(r.Metric) > math.MaxUint32 {
			return nil, fmt.Errorf("route: metric %d is not 0 to 4294967295", r.Metric)
		}
		b = netlink.AppendAttr(b, syscall.RTA_PRIORITY, netlink.U32(uint32(r.Metric))) //nolint:gosec // G115: 0 to MaxUint32, checked above
	}
	return b, nil
}

// AddAsRoot adds r to the main routing table, as ip route add does. It fails
// with syscall.EEXIST if a route to the same prefix with the same metric is
// there.
//
// The route is built from r: Prefix (required; masked, so 192.0.2.7/24 is
// 192.0.2.0/24), Gateway and Interface (either may be left out, not both; a
// link-local gateway's zone names the interface when Interface is ""), Metric
// (sent when HasMetric is set or Metric is not 0; 0 to 4294967295; the kernel's
// default is 0 for IPv4 and 1024 for IPv6), or, with Reject, an unreachable
// route (Gateway and Interface ignored). Scoped is ignored. The route goes into
// the main table with protocol "static", as ip route add would put it. A route
// with no Gateway is on-link (scope link).
//
// An invalid Prefix, an Interface that does not exist, a Gateway of the other
// family, or a Metric outside 0 to 4294967295 fails before anything is sent.
// The kernel's errors are wrapped with the route, so errors.Is finds the errno
// (syscall.ENETUNREACH for a gateway on no connected network, for one). It
// needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func AddAsRoot(r Route) error {
	b, err := rtmsg(r)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWROUTE, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b})
	return wrap("adding", r, err)
}

// ReplaceAsRoot adds r, or replaces the route to the same prefix with the same
// metric (whatever its gateway or interface), as ip route replace does.
//
// The route is built from r: Prefix (required; masked, so 192.0.2.7/24 is
// 192.0.2.0/24), Gateway and Interface (either may be left out, not both; a
// link-local gateway's zone names the interface when Interface is ""), Metric
// (sent when HasMetric is set or Metric is not 0; 0 to 4294967295; the kernel's
// default is 0 for IPv4 and 1024 for IPv6), or, with Reject, an unreachable
// route (Gateway and Interface ignored). Scoped is ignored. The route goes into
// the main table with protocol "static", as ip route add would put it. A route
// with no Gateway is on-link (scope link).
//
// An invalid Prefix, an Interface that does not exist, a Gateway of the other
// family, or a Metric outside 0 to 4294967295 fails before anything is sent.
// The kernel's errors are wrapped with the route, so errors.Is finds the errno
// (syscall.ENETUNREACH for a gateway on no connected network, for one). It
// needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func ReplaceAsRoot(r Route) error {
	b, err := rtmsg(r)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWROUTE, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagReplace, Body: b})
	return wrap("replacing", r, err)
}

// DeleteAsRoot removes the route r describes from the main routing table, as
// ip route del does: the kernel matches Prefix, and Gateway, Interface and
// Metric where they are given, so a route can be removed by its prefix alone.
// It fails with syscall.ESRCH if no route matches. Prefix is required; the
// rest is built as for [AddAsRoot]. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func DeleteAsRoot(r Route) error {
	b, err := rtmsg(r)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELROUTE, Flags: netlink.FlagAck, Body: b})
	return wrap("removing", r, err)
}

func wrap(what string, r Route, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("route: %s the route to %v: %w", what, r.Prefix, err)
}
