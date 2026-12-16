//go:build linux

package wg

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/addr"
	"github.com/dmartsapp/go-net/iface"
	"github.com/dmartsapp/go-net/netlink"
	"github.com/dmartsapp/go-net/route"
)

var (
	errNoKey     = errors.New("wg: no key: a device takes its private key (NewKey), a peer its public key")
	errPort      = errors.New("wg: a UDP port is 1 to 65535")
	errKeepAlive = errors.New("wg: a keepalive is 0 (off) to 65535 seconds")
)

const (
	family        = "wireguard"
	familyVersion = 1
	cmdGetDevice  = 0 // WG_CMD_GET_DEVICE
	cmdSetDevice  = 1 // WG_CMD_SET_DEVICE
)

// genl is WireGuard's generic netlink family; the kernel loads the module
// when it is asked for it.
func genl() (netlink.Genl, error) {
	g, err := netlink.GenlFamily(family, familyVersion)
	if err != nil {
		return g, fmt.Errorf("wg: no wireguard in this kernel (the wireguard module, Linux 5.6+): %w", err)
	}
	return g, nil
}

func set(name string, attrs []byte) error {
	g, err := genl()
	if err != nil {
		return err
	}
	if _, err := g.Do(cmdSetDevice, false, attrs); err != nil {
		return fmt.Errorf("wg: %s: %w", name, err)
	}
	return nil
}

// AddAsRoot creates the WireGuard interface name with private key key, and
// brings it up: with the MTU [MTU] gives (1420 by default), the addresses
// [Address] gives, on the port [Listen] gives. It has no peers until
// [SetPeerAsRoot]. If any step fails, the interface is removed again, so a
// failure leaves nothing behind.
//
// It fails before anything is made for the zero key or a port outside 0 to
// 65535, with syscall.EEXIST if the name is taken, and with an error that says
// so if the kernel has no wireguard (the module, Linux 5.6+). The naming rules
// are go-net/iface's (at most 15 bytes). It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
func AddAsRoot(name string, key Key, opts ...Option) (err error) {
	d := deviceOptions(opts)
	if key.IsZero() {
		return errNoKey
	}
	if d.listen < 0 || d.listen > 65535 {
		return errPort
	}
	if _, err := iface.AddWireGuardAsRoot(name, iface.Down); err != nil {
		return fmt.Errorf("wg: creating %s: %w", name, err)
	}
	defer func() {
		if err != nil {
			_ = iface.DeleteAsRoot(name)
		}
	}()
	if err := set(name, setDevice(name, &key, d.listen)); err != nil {
		return err
	}
	if err := iface.SetMTUAsRoot(name, d.mtu); err != nil {
		return fmt.Errorf("wg: %s: MTU %d: %w", name, d.mtu, err)
	}
	for _, p := range d.addrs {
		o := []addr.Option{addr.On(name)}
		if p.Addr().Is6() {
			o = append(o, addr.NoDAD)
		}
		if err := addr.AddAsRoot(p, o...); err != nil {
			return fmt.Errorf("wg: %s: %w", name, err)
		}
	}
	if err := iface.SetUpAsRoot(name, true); err != nil {
		return fmt.Errorf("wg: %s: up: %w", name, err)
	}
	return nil
}

// SetPeerAsRoot adds the peer with public key public to the device name, or
// changes it: what the options give is set, the rest is left as it is
// (Allow, when given, replaces the peer's networks). Routes to the networks
// are added and removed as [Allow] says.
//
// It fails for the zero key, and as each option says, before anything
// changes; if the device does not exist, with an error that wraps
// syscall.ENODEV. If the peer was set but a route could not be added, the
// peer stays set and the error says which route. It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
func SetPeerAsRoot(name string, public Key, opts ...PeerOption) error {
	p := peerOptions(opts)
	if public.IsZero() {
		return errNoKey
	}
	sp := setPeer{public: public, preshared: p.preshared, keepAlive: -1}
	if p.endpoint != "" {
		ua, err := net.ResolveUDPAddr("udp", p.endpoint)
		if err != nil {
			return fmt.Errorf("wg: endpoint %s: %w", p.endpoint, err)
		}
		if ua.Port == 0 {
			return fmt.Errorf("wg: endpoint %s: %w", p.endpoint, errPort)
		}
		ap := ua.AddrPort()
		sp.endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if ua.Zone != "" {
			if ifc, err := net.InterfaceByName(ua.Zone); err == nil {
				sp.scope = uint32(ifc.Index) //nolint:gosec // G115: an index the kernel gave: 1 to MaxInt32
			} else if n, err := strconv.ParseUint(ua.Zone, 10, 32); err == nil {
				sp.scope = uint32(n)
			}
		}
		sp.keepAlive = int(DefaultKeepAlive / time.Second)
	}
	if p.keepGiven {
		s := p.keepAlive / time.Second
		if s < 0 || s > 65535 {
			return errKeepAlive
		}
		sp.keepAlive = int(s)
	}
	for _, a := range p.allowed {
		if !a.IsValid() {
			return fmt.Errorf("wg: allowed network %v: not a network (10.9.0.2/32)", a)
		}
	}
	routes := p.allowGiven && !p.noRoutes
	var before []netip.Prefix
	if routes {
		if err := routable(name, p.allowed); err != nil {
			return err
		}
		if d, err := ShowAsRoot(name); err == nil {
			if old, ok := d.Peer(public); ok {
				before = old.Allowed
			}
		}
	}
	if p.allowGiven {
		sp.allowed, sp.replaceAllowed = p.allowed, true
	}
	if err := set(name, setDevice(name, nil, -1, sp)); err != nil {
		return err
	}
	if !routes {
		return nil
	}
	for _, old := range before {
		if !contains(p.allowed, old) {
			deleteRoute(name, old)
		}
	}
	for _, a := range p.allowed {
		if a = a.Masked(); a.Bits() > 0 {
			err := route.AddAsRoot(route.Route{Prefix: a, Interface: name})
			if err != nil && !errors.Is(err, syscall.EEXIST) {
				return fmt.Errorf("wg: %w", err)
			}
		}
	}
	return nil
}

// RemovePeerAsRoot removes the peer with public key public from the device
// name, and the routes through the device to the networks it was allowed. A
// peer the device does not have is no error. If the device does not exist,
// the error wraps syscall.ENODEV. It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
func RemovePeerAsRoot(name string, public Key) error {
	d, err := ShowAsRoot(name)
	if err != nil {
		return err
	}
	old, ok := d.Peer(public)
	if !ok {
		return nil
	}
	if err := set(name, setDevice(name, nil, -1, setPeer{public: public, remove: true})); err != nil {
		return err
	}
	for _, a := range old.Allowed {
		deleteRoute(name, a)
	}
	return nil
}

// ShowAsRoot is the device name: its public key, port and peers, each with its
// endpoint, networks, keepalive, last handshake and the bytes sent each way.
// Peers come in the kernel's order. A link-local endpoint carries its
// interface's name as its zone. If the device does not exist (or is not a
// WireGuard device), the error wraps syscall.ENODEV. It needs root
// (CAP_NET_ADMIN): the kernel shows WireGuard devices to root only.
func ShowAsRoot(name string) (Device, error) {
	g, err := genl()
	if err != nil {
		return Device{}, err
	}
	msgs, err := g.Do(cmdGetDevice, true, netlink.AppendAttr(nil, devIfname, netlink.CString(name)))
	if err != nil {
		return Device{}, fmt.Errorf("wg: %s: %w", name, err)
	}
	d := parseDevice(msgs)
	for i, p := range d.Peers {
		if z := p.Endpoint.Addr().Zone(); z != "" {
			if n, err := strconv.Atoi(z); err == nil {
				if ifc, err := net.InterfaceByIndex(n); err == nil {
					d.Peers[i].Endpoint = netip.AddrPortFrom(p.Endpoint.Addr().WithZone(ifc.Name), p.Endpoint.Port())
				}
			}
		}
	}
	return d, nil
}

// DeleteAsRoot removes the device name, with its addresses, its peers and
// every route through it; the private key goes with it. A device that does
// not exist is an error, from go-net/iface. It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
func DeleteAsRoot(name string) error {
	if err := iface.DeleteAsRoot(name); err != nil {
		return fmt.Errorf("wg: removing %s: %w", name, err)
	}
	return nil
}

// routable is an error if a network in ps has a route through another
// interface than name: sending to it through the tunnel would take that
// route's place. One through name already is fine (the device's own network,
// from its address). A default route (/0) gets no route at all: it would take
// the tunnel's own packets.
func routable(name string, ps []netip.Prefix) error {
	table, err := route.Table()
	if err != nil {
		return fmt.Errorf("wg: %w", err)
	}
	for _, p := range ps {
		p = p.Masked()
		for _, r := range table {
			if p.Bits() > 0 && r.Prefix == p && r.Interface != name {
				return fmt.Errorf("wg: %v is routed through %s; NoRoutes leaves the routing table alone", p, cmp.Or(r.Interface, "a reject route"))
			}
		}
	}
	return nil
}

// deleteRoute removes the route to p through the device name, if there is one.
func deleteRoute(name string, p netip.Prefix) {
	if p = p.Masked(); p.Bits() > 0 {
		_ = route.DeleteAsRoot(route.Route{Prefix: p, Interface: name})
	}
}

func contains(ps []netip.Prefix, p netip.Prefix) bool {
	for _, q := range ps {
		if q.Masked() == p.Masked() {
			return true
		}
	}
	return false
}
