//go:build linux

package route

import (
	"errors"
	"fmt"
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
	b[1] = byte(p.Bits())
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
		b = netlink.AppendAttr(b, syscall.RTA_OIF, netlink.U32(uint32(ifc.Index)))
	}
	if r.Gateway.IsValid() {
		gw := r.Gateway.Unmap()
		if gw.Is4() != p.Addr().Is4() {
			return nil, fmt.Errorf("route: gateway %v is not of %v's family", gw, p)
		}
		b = netlink.AppendAttr(b, syscall.RTA_GATEWAY, gw.AsSlice())
	}
	if r.HasMetric || r.Metric != 0 {
		b = netlink.AppendAttr(b, syscall.RTA_PRIORITY, netlink.U32(uint32(r.Metric)))
	}
	return b, nil
}

// AddAsRoot adds r to the main routing table, as ip route add does: Prefix,
// with Gateway and Interface (either may be left out, not both), Metric, or -
// with Reject - an unreachable route. It needs root (CAP_NET_ADMIN), and fails
// with syscall.EEXIST if the route is there.
func AddAsRoot(r Route) error {
	b, err := rtmsg(r)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWROUTE, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b})
	return wrap("adding", r, err)
}

// ReplaceAsRoot adds r, or replaces the route to the same prefix with the
// same metric, as ip route replace does. It needs root (CAP_NET_ADMIN).
func ReplaceAsRoot(r Route) error {
	b, err := rtmsg(r)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWROUTE, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagReplace, Body: b})
	return wrap("replacing", r, err)
}

// DeleteAsRoot removes the route r describes from the main routing table
// (syscall.ESRCH if there is none). It needs root (CAP_NET_ADMIN).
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
