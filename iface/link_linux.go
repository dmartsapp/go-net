//go:build linux

package iface

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/dmartsapp/go-net/netlink"
)

// Attributes the standard library does not name.
const (
	iflaInfoKind         = 1  // IFLA_INFO_KIND
	iflaInfoData         = 2  // IFLA_INFO_DATA
	iflaIPTunLocal       = 2  // IFLA_IPTUN_LOCAL
	iflaIPTunRemote      = 3  // IFLA_IPTUN_REMOTE
	iflaIPTunTTL         = 4  // IFLA_IPTUN_TTL
	iflaIPTunCollectMeta = 19 // IFLA_IPTUN_COLLECT_METADATA
	vethInfoPeer         = 1  // VETH_INFO_PEER
)

func ifinfomsg(index int, flags, change uint32) []byte {
	b := make([]byte, syscall.SizeofIfInfomsg)
	netlink.Native.PutUint32(b[4:8], uint32(int32(index)))
	netlink.Native.PutUint32(b[8:12], flags)
	netlink.Native.PutUint32(b[12:16], change)
	return b
}

func options(opts []Option) create {
	var c create
	for _, o := range opts {
		if o != nil {
			o(&c)
		}
	}
	return c
}

var errIndex = errors.New("iface: an interface index is positive (or left out: the next free one)")

// createFlags are the interface flags c asks for, and the ones it sets.
func createFlags(c create) (flags, change uint32) {
	change = syscall.IFF_UP | syscall.IFF_NOARP
	if !c.down {
		flags |= syscall.IFF_UP
	}
	if c.noARP {
		flags |= syscall.IFF_NOARP
	}
	return flags, change
}

// add creates the interface and returns it as the kernel made it.
func add(name string, c create, info []byte) (Link, error) {
	if c.index < 0 || c.peerIndex < 0 {
		return Link{}, errIndex
	}
	flags, change := createFlags(c)
	b := ifinfomsg(c.index, flags, change)
	b = netlink.AppendAttr(b, syscall.IFLA_IFNAME, netlink.CString(name))
	b = netlink.AppendNested(b, syscall.IFLA_LINKINFO, info)
	if _, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b}); err != nil {
		return Link{}, err
	}
	return ByName(name)
}

// AddDummyAsRoot creates a dummy interface: one that takes addresses and drops
// what is sent through it. It fails (syscall.EEXIST) if the name is taken.
// It needs root (CAP_NET_ADMIN).
func AddDummyAsRoot(name string, opts ...Option) (Link, error) {
	return add(name, options(opts), netlink.AppendAttr(nil, iflaInfoKind, []byte("dummy")))
}

// AddWireGuardAsRoot creates a WireGuard interface, without keys or peers: the
// wg package configures it. It needs the wireguard kernel module (in Linux
// since 5.6), and root (CAP_NET_ADMIN).
func AddWireGuardAsRoot(name string, opts ...Option) (Link, error) {
	return add(name, options(opts), netlink.AppendAttr(nil, iflaInfoKind, []byte("wireguard")))
}

// AddIPIPExternalAsRoot creates an IP-in-IP tunnel in collect-metadata mode: it
// takes IP-in-IP packets from any sender and unwraps them (one such interface
// per network namespace).
// It needs root (CAP_NET_ADMIN).
func AddIPIPExternalAsRoot(name string, opts ...Option) (Link, error) {
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("ipip"))
	info = netlink.AppendNested(info, iflaInfoData, netlink.AppendAttr(nil, iflaIPTunCollectMeta, nil))
	return add(name, options(opts), info)
}

var errIPIPFamily = errors.New("iface: an IP-in-IP tunnel's ends are IPv4 addresses")

// AddIPIPAsRoot creates a point-to-point IP-in-IP tunnel to remote, an IPv4
// address. LocalEnd and TTL are optional.
// It needs root (CAP_NET_ADMIN).
func AddIPIPAsRoot(name string, remote netip.Addr, opts ...Option) (Link, error) {
	t := options(opts)
	if !remote.Unmap().Is4() || (t.local.IsValid() && !t.local.Unmap().Is4()) {
		return Link{}, errIPIPFamily
	}
	var data []byte
	if t.local.IsValid() {
		data = netlink.AppendAttr(data, iflaIPTunLocal, t.local.Unmap().AsSlice())
	}
	data = netlink.AppendAttr(data, iflaIPTunRemote, remote.Unmap().AsSlice())
	data = netlink.AppendAttr(data, iflaIPTunTTL, []byte{t.ttl})
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("ipip"))
	info = netlink.AppendNested(info, iflaInfoData, data)
	return add(name, t, info)
}

// AddVethAsRoot creates a pair of virtual Ethernet interfaces: what one sends,
// the other receives. The other end is named by Peer, or is name with "p"
// added. The options apply to both, but Index to name only and PeerIndex to
// the peer only. It returns name's Link; ByName finds the peer's.
// It needs root (CAP_NET_ADMIN).
func AddVethAsRoot(name string, opts ...Option) (Link, error) {
	c := options(opts)
	peer := c.peer
	if peer == "" {
		peer = name + "p"
	}
	// The peer is created down and brought up after: the kernel configures it
	// before the pair is joined, and a veth without its peer will not come up
	// (ENOTCONN).
	flags, change := createFlags(c)
	p := ifinfomsg(c.peerIndex, flags&^syscall.IFF_UP, change)
	p = netlink.AppendAttr(p, syscall.IFLA_IFNAME, netlink.CString(peer))
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("veth"))
	info = netlink.AppendNested(info, iflaInfoData, netlink.AppendNested(nil, vethInfoPeer, p))
	l, err := add(name, c, info)
	if err != nil || c.down {
		return l, err
	}
	return l, SetUpAsRoot(peer, true)
}

// index is the index of the interface called name.
func index(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("iface: %w", err)
	}
	return ifc.Index, nil
}

func set(name string, attrs []byte) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	b := append(ifinfomsg(i, 0, 0), attrs...)
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck, Body: b})
	return err
}

// SetMTUAsRoot sets the interface's MTU (syscall.EINVAL if it is out of range).
// It needs root (CAP_NET_ADMIN).
func SetMTUAsRoot(name string, mtu int) error {
	v := make([]byte, 4)
	netlink.Native.PutUint32(v, uint32(mtu))
	return set(name, netlink.AppendAttr(nil, syscall.IFLA_MTU, v))
}

// SetHardwareAddrAsRoot sets the interface's hardware (MAC) address.
// It needs root (CAP_NET_ADMIN).
func SetHardwareAddrAsRoot(name string, mac net.HardwareAddr) error {
	return set(name, netlink.AppendAttr(nil, syscall.IFLA_ADDRESS, mac))
}

// SetUpAsRoot brings the interface up, or down.
// It needs root (CAP_NET_ADMIN).
func SetUpAsRoot(name string, up bool) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	var flags uint32
	if up {
		flags = syscall.IFF_UP
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck, Body: ifinfomsg(i, flags, syscall.IFF_UP)})
	return err
}

// DeleteAsRoot removes the interface; a veth pair goes with either end.
// It needs root (CAP_NET_ADMIN).
func DeleteAsRoot(name string) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELLINK, Flags: netlink.FlagAck, Body: ifinfomsg(i, 0, 0)})
	return err
}

// List returns every interface, with its kind.
func List() ([]Link, error) {
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_GETLINK, Flags: netlink.FlagDump, Body: ifinfomsg(0, 0, 0)})
	if err != nil {
		return nil, err
	}
	var out []Link
	for _, m := range msgs {
		if l, ok := parse(m); ok {
			out = append(out, l)
		}
	}
	return out, nil
}

// ByName is the interface called name.
func ByName(name string) (Link, error) {
	list, err := List()
	if err != nil {
		return Link{}, err
	}
	for _, l := range list {
		if l.Name == name {
			return l, nil
		}
	}
	return Link{}, syscall.ENODEV
}

func parse(m netlink.Message) (Link, bool) {
	if m.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
		return Link{}, false
	}
	d := m.Data
	l := Link{Index: int(int32(netlink.Native.Uint32(d[4:8])))}
	raw := netlink.Native.Uint32(d[8:12])
	for _, f := range []struct {
		sys uint32
		net net.Flags
	}{{syscall.IFF_UP, net.FlagUp}, {syscall.IFF_BROADCAST, net.FlagBroadcast}, {syscall.IFF_LOOPBACK, net.FlagLoopback},
		{syscall.IFF_POINTOPOINT, net.FlagPointToPoint}, {syscall.IFF_MULTICAST, net.FlagMulticast}, {syscall.IFF_RUNNING, net.FlagRunning}} {
		if raw&f.sys != 0 {
			l.Flags |= f.net
		}
	}
	for _, a := range netlink.ParseAttrs(d[syscall.SizeofIfInfomsg:]) {
		switch a.Type {
		case syscall.IFLA_IFNAME:
			l.Name = netlink.String(a.Data)
		case syscall.IFLA_MTU:
			if len(a.Data) >= 4 {
				l.MTU = int(netlink.Native.Uint32(a.Data))
			}
		case syscall.IFLA_ADDRESS:
			if len(a.Data) > 0 && !allZero(a.Data) {
				l.HardwareAddr = net.HardwareAddr(append([]byte(nil), a.Data...))
			}
		case syscall.IFLA_LINKINFO:
			for _, i := range netlink.ParseAttrs(a.Data) {
				if i.Type == iflaInfoKind {
					l.Kind = netlink.String(i.Data)
				}
			}
		}
	}
	return l, l.Name != ""
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
