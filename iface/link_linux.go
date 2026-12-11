//go:build linux

package iface

import (
	"errors"
	"net"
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

// createFlags are the interface flags opts ask for, and the ones they set.
func createFlags(opts []Option) (flags, change uint32) {
	var o Option
	for _, x := range opts {
		o |= x
	}
	change = syscall.IFF_UP | syscall.IFF_NOARP
	if o&Down == 0 {
		flags |= syscall.IFF_UP
	}
	if o&NoARP != 0 {
		flags |= syscall.IFF_NOARP
	}
	return flags, change
}

func create(name string, opts []Option, info []byte) error {
	flags, change := createFlags(opts)
	b := ifinfomsg(0, flags, change)
	b = netlink.AppendAttr(b, syscall.IFLA_IFNAME, netlink.CString(name))
	b = netlink.AppendNested(b, syscall.IFLA_LINKINFO, info)
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, Body: b})
	return err
}

// AddDummyAsRoot creates a dummy interface: one that takes addresses and drops what
// is sent through it. It fails (syscall.EEXIST) if the name is taken.
// It needs root (CAP_NET_ADMIN).
func AddDummyAsRoot(name string, opts ...Option) error {
	return create(name, opts, netlink.AppendAttr(nil, iflaInfoKind, []byte("dummy")))
}

// AddIPIPExternalAsRoot creates an IP-in-IP tunnel in collect-metadata mode: it takes
// IP-in-IP packets from any sender and unwraps them (one such interface per
// network namespace).
// It needs root (CAP_NET_ADMIN).
func AddIPIPExternalAsRoot(name string, opts ...Option) error {
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("ipip"))
	info = netlink.AppendNested(info, iflaInfoData, netlink.AppendAttr(nil, iflaIPTunCollectMeta, nil))
	return create(name, opts, info)
}

var errIPIPFamily = errors.New("iface: an IP-in-IP tunnel's ends are IPv4 addresses")

// AddIPIPAsRoot creates a point-to-point IP-in-IP tunnel between t.Local and t.Remote.
// It needs root (CAP_NET_ADMIN).
func AddIPIPAsRoot(name string, t IPIP, opts ...Option) error {
	if !t.Remote.Unmap().Is4() || (t.Local.IsValid() && !t.Local.Unmap().Is4()) {
		return errIPIPFamily
	}
	var data []byte
	if t.Local.IsValid() {
		data = netlink.AppendAttr(data, iflaIPTunLocal, t.Local.Unmap().AsSlice())
	}
	data = netlink.AppendAttr(data, iflaIPTunRemote, t.Remote.Unmap().AsSlice())
	data = netlink.AppendAttr(data, iflaIPTunTTL, []byte{t.TTL})
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("ipip"))
	info = netlink.AppendNested(info, iflaInfoData, data)
	return create(name, opts, info)
}

// AddVethAsRoot creates a pair of virtual Ethernet interfaces, name and peer: what
// one sends, the other receives. The options apply to both. It needs root
// (CAP_NET_ADMIN).
func AddVethAsRoot(name, peer string, opts ...Option) error {
	// The peer is created down and brought up after: the kernel configures it
	// before the pair is joined, and a veth without its peer will not come up
	// (ENOTCONN).
	flags, change := createFlags(opts)
	p := ifinfomsg(0, flags&^syscall.IFF_UP, change)
	p = netlink.AppendAttr(p, syscall.IFLA_IFNAME, netlink.CString(peer))
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("veth"))
	info = netlink.AppendNested(info, iflaInfoData, netlink.AppendNested(nil, vethInfoPeer, p))
	if err := create(name, opts, info); err != nil {
		return err
	}
	if flags&syscall.IFF_UP == 0 {
		return nil
	}
	ifc, err := net.InterfaceByName(peer)
	if err != nil {
		return err
	}
	return SetUpAsRoot(ifc.Index, true)
}

func set(index int, attrs []byte) error {
	b := append(ifinfomsg(index, 0, 0), attrs...)
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck, Body: b})
	return err
}

// SetMTUAsRoot sets the interface's MTU (syscall.EINVAL if it is out of range).
// It needs root (CAP_NET_ADMIN).
func SetMTUAsRoot(index, mtu int) error {
	v := make([]byte, 4)
	netlink.Native.PutUint32(v, uint32(mtu))
	return set(index, netlink.AppendAttr(nil, syscall.IFLA_MTU, v))
}

// SetHardwareAddrAsRoot sets the interface's hardware (MAC) address.
// It needs root (CAP_NET_ADMIN).
func SetHardwareAddrAsRoot(index int, mac net.HardwareAddr) error {
	return set(index, netlink.AppendAttr(nil, syscall.IFLA_ADDRESS, mac))
}

// SetUpAsRoot brings the interface up, or down.
// It needs root (CAP_NET_ADMIN).
func SetUpAsRoot(index int, up bool) error {
	var flags uint32
	if up {
		flags = syscall.IFF_UP
	}
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_NEWLINK, Flags: netlink.FlagAck, Body: ifinfomsg(index, flags, syscall.IFF_UP)})
	return err
}

// DeleteAsRoot removes the interface (syscall.ENODEV if there is none).
// It needs root (CAP_NET_ADMIN).
func DeleteAsRoot(index int) error {
	_, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELLINK, Flags: netlink.FlagAck, Body: ifinfomsg(index, 0, 0)})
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
