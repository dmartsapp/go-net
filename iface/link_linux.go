//go:build linux

package iface

import (
	"errors"
	"fmt"
	"math"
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
	nl80211CmdGetWiphy   = 1  // NL80211_CMD_GET_WIPHY
)

func ifinfomsg(index int, flags, change uint32) []byte {
	b := make([]byte, syscall.SizeofIfInfomsg)
	netlink.Native.PutUint32(b[4:8], uint32(int32(index))) //nolint:gosec // G115: the kernel's indices are int32, and add refuses any other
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

var errIndex = errors.New("iface: an interface index is 1 to 2147483647 (or left out: the next free one)")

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
	if c.index < 0 || c.peerIndex < 0 || int64(c.index) > math.MaxInt32 || int64(c.peerIndex) > math.MaxInt32 {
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
// what is sent through it, the usual home of a virtual IP that must be local
// but not on a wire. It applies [NoARP], [Down] and [Index]; the other options
// are ignored. It returns the interface as the kernel made it (its Index,
// MTU 1500, a random hardware address).
//
// name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It fails with syscall.EEXIST if the name (or the Index) is taken.
// It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func AddDummyAsRoot(name string, opts ...Option) (Link, error) {
	return add(name, options(opts), netlink.AppendAttr(nil, iflaInfoKind, []byte("dummy")))
}

// AddWireGuardAsRoot creates a WireGuard interface, without keys or peers: the
// wg package configures it. It applies [NoARP], [Down] and [Index]; a
// WireGuard interface has no hardware address, and MTU 1420.
//
// It needs the wireguard kernel module (in Linux since 5.6; the kernel loads
// it on demand), and fails with syscall.EOPNOTSUPP without it. name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It
// fails with syscall.EEXIST if the name is taken. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func AddWireGuardAsRoot(name string, opts ...Option) (Link, error) {
	return add(name, options(opts), netlink.AppendAttr(nil, iflaInfoKind, []byte("wireguard")))
}

// AddIPIPExternalAsRoot creates an IP-in-IP tunnel in collect-metadata
// ("external") mode: it takes IP-in-IP packets (IP protocol 4) from any sender
// and unwraps them, which is what an IPVS backend behind tunnel forwarding
// needs. A network namespace can have only one: a second fails with
// syscall.EEXIST. It applies [NoARP], [Down] and [Index]. It needs the ipip
// kernel module (loaded on demand). name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func AddIPIPExternalAsRoot(name string, opts ...Option) (Link, error) {
	info := netlink.AppendAttr(nil, iflaInfoKind, []byte("ipip"))
	info = netlink.AppendNested(info, iflaInfoData, netlink.AppendAttr(nil, iflaIPTunCollectMeta, nil))
	return add(name, options(opts), info)
}

var errIPIPFamily = errors.New("iface: an IP-in-IP tunnel's ends are IPv4 addresses")

// AddIPIPAsRoot creates a point-to-point IP-in-IP tunnel to remote, an IPv4
// address: what is routed into the interface is wrapped in an IPv4 packet to
// remote. [LocalEnd] sets the outer source address and [TTL] the outer TTL;
// [NoARP], [Down] and [Index] apply too.
//
// It fails before anything is sent if remote, or the LocalEnd, is not an IPv4
// address (an IPv4-mapped IPv6 address counts as IPv4). It needs the ipip
// kernel module (loaded on demand). name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). It fails with syscall.EEXIST if
// the name is taken. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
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
// the other receives, the usual way to join two network namespaces. The other
// end is named by [Peer], or is name with "p" added (veth0 and veth0p). [NoARP]
// and [Down] apply to both ends, [Index] to name only and [PeerIndex] to the
// peer only. Both ends come up unless Down is given.
//
// It returns name's Link; [ByName] finds the peer's. name is at most 15 bytes (IFNAMSIZ less the NUL), without "/" or spaces;
// the kernel refuses another (syscall.EINVAL or syscall.ERANGE). The same goes for
// the peer's name. It fails with syscall.EEXIST if either name is taken. If
// the pair was created but the peer could not be brought up, the Link is
// returned together with that error. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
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

// SetMTUAsRoot sets the interface's MTU in bytes: the largest packet it sends,
// IP header included (1500 on Ethernet). The range depends on the interface's
// kind: a NIC's driver sets one, veth starts at 68, and a dummy takes any
// value; one outside it fails with syscall.EINVAL - and one below 0 or above
// 2147483647 does before anything is sent. Below 1280 the kernel turns IPv6
// off on the interface. An interface that does not exist fails before
// anything is sent, with an error that wraps net.InterfaceByName's. It needs
// root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func SetMTUAsRoot(name string, mtu int) error {
	if mtu < 0 || int64(mtu) > math.MaxInt32 {
		return fmt.Errorf("iface: MTU %d: %w", mtu, syscall.EINVAL)
	}
	v := make([]byte, 4)
	netlink.Native.PutUint32(v, uint32(mtu)) //nolint:gosec // G115: 0 to MaxInt32, checked above
	return set(name, netlink.AppendAttr(nil, syscall.IFLA_MTU, v))
}

// SetHardwareAddrAsRoot sets the interface's hardware (MAC) address. mac must
// be as long as the interface's kind uses (6 bytes for Ethernet, veth and
// dummy); the kernel refuses another length (syscall.EINVAL), and a multicast
// address (low bit of the first byte set) with syscall.EADDRNOTAVAIL. Some
// drivers need the interface down first (syscall.EBUSY). An interface that does not exist fails before anything is sent, with an
// error that wraps net.InterfaceByName's. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func SetHardwareAddrAsRoot(name string, mac net.HardwareAddr) error {
	return set(name, netlink.AppendAttr(nil, syscall.IFLA_ADDRESS, mac))
}

// SetUpAsRoot brings the interface up (up true) or down, as "ip link set
// name up" does; nothing else about it changes. Bringing up a veth end whose
// peer is down works, but it carries nothing (no RUNNING flag) until the peer
// is up too. An interface that does not exist fails before anything is sent, with an
// error that wraps net.InterfaceByName's. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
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

// DeleteAsRoot removes the interface and every address and route on it; a veth
// pair goes with either end. Physical interfaces cannot be removed
// (syscall.EOPNOTSUPP). An interface that does not exist fails before anything is sent, with an
// error that wraps net.InterfaceByName's. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
func DeleteAsRoot(name string) error {
	i, err := index(name)
	if err != nil {
		return err
	}
	_, err = netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_DELLINK, Flags: netlink.FlagAck, Body: ifinfomsg(i, 0, 0)})
	return err
}

// List returns every interface in the network namespace, in index order,
// with its kind ([Link.Kind]: a virtual one's driver, or "loopback" or
// "ethernet") and its addresses ([Link.Addrs]). It needs no
// privilege. It asks the kernel over netlink, twice whatever the number of
// interfaces, so it sees interfaces with no address and ones that are down.
func List() ([]Link, error) {
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: syscall.RTM_GETLINK, Flags: netlink.FlagDump, Body: ifinfomsg(0, 0, 0)})
	if err != nil {
		return nil, err
	}
	var out []Link
	wifi := -1 // whether there is a Wi-Fi radio: -1 not asked yet
	for _, m := range msgs {
		l, typ, ok := parse(m)
		if !ok {
			continue
		}
		if l.Kind == "" {
			switch typ {
			case syscall.ARPHRD_LOOPBACK:
				l.Kind = "loopback"
			case syscall.ARPHRD_ETHER:
				if wifi < 0 {
					wifi = wifiRadio()
				}
				if wifi == 0 {
					l.Kind = "ethernet"
				}
			}
		}
		out = append(out, l)
	}
	return withAddrs(out)
}

// wifiRadio is 0 when this machine has no Wi-Fi radio in this network
// namespace - no nl80211 generic netlink family, or one that lists no radio
// (wiphy) - so an Ethernet-type interface with no virtual driver is wired
// Ethernet. It is 1 when there is a radio, or it cannot tell: Wi-Fi
// interfaces are Ethernet-type too, and telling them apart is not tested yet.
func wifiRadio() int {
	nl80211, err := netlink.GenlFamily("nl80211", 1)
	if errors.Is(err, syscall.ENOENT) {
		return 0
	}
	if err != nil {
		return 1
	}
	if radios, err := nl80211.Do(nl80211CmdGetWiphy, true, nil); err == nil && len(radios) == 0 {
		return 0
	}
	return 1
}

// ByName is the interface called name, exactly (case matters on Linux), with
// its kind and addresses. It needs no privilege. A name that is no interface fails with
// syscall.ENODEV.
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

// parse decodes one RTM_NEWLINK message, with the link's type (ARPHRD_*).
func parse(m netlink.Message) (Link, uint16, bool) {
	if m.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
		return Link{}, 0, false
	}
	d := m.Data
	typ := netlink.Native.Uint16(d[2:4])
	l := Link{Index: int(int32(netlink.Native.Uint32(d[4:8])))} //nolint:gosec // G115: ifi_index is a C int, read back as one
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
	return l, typ, l.Name != ""
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
