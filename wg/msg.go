package wg

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"time"

	"github.com/dmartsapp/go-net/netlink"
)

// This file: WireGuard's generic netlink messages (include/uapi/linux/wireguard.h),
// written and read on every system so they can be tested anywhere.

const (
	devIfname     = 2
	devPrivateKey = 3
	devPublicKey  = 4
	devListenPort = 6
	devPeers      = 8

	peerPublicKey     = 1
	peerPresharedKey  = 2
	peerFlags         = 3
	peerEndpoint      = 4
	peerKeepAlive     = 5
	peerLastHandshake = 6
	peerRxBytes       = 7
	peerTxBytes       = 8
	peerAllowedIPs    = 9

	allowedFamily = 1
	allowedAddr   = 2
	allowedMask   = 3

	flagRemoveMe          = 1
	flagReplaceAllowedIPs = 2

	afInet  = 2
	afInet6 = 10
)

// setPeer is one peer's part of a set message.
type setPeer struct {
	public         Key
	remove         bool
	preshared      Key // zero: left as it is
	endpoint       netip.AddrPort
	scope          uint32 // an IPv6 endpoint's zone, as an interface index
	keepAlive      int    // seconds; -1: left as it is
	allowed        []netip.Prefix
	replaceAllowed bool
}

// setDevice is a set message's attributes: name's private key and listen port
// when given (nil, -1: left as they are), and peers.
func setDevice(name string, private *Key, listen int, peers ...setPeer) []byte {
	b := netlink.AppendAttr(nil, devIfname, netlink.CString(name))
	if private != nil {
		b = netlink.AppendAttr(b, devPrivateKey, private[:])
	}
	if listen >= 0 {
		b = netlink.AppendAttr(b, devListenPort, netlink.U16(uint16(listen))) //nolint:gosec // G115: 0 to 65535: AddAsRoot checks it
	}
	if len(peers) > 0 {
		var list []byte
		for _, p := range peers {
			list = netlink.AppendNested(list, 0, p.encode())
		}
		b = netlink.AppendNested(b, devPeers, list)
	}
	return b
}

func (p setPeer) encode() []byte {
	b := netlink.AppendAttr(nil, peerPublicKey, p.public[:])
	var flags uint32
	if p.remove {
		flags |= flagRemoveMe
	}
	if p.replaceAllowed {
		flags |= flagReplaceAllowedIPs
	}
	if flags != 0 {
		b = netlink.AppendAttr(b, peerFlags, netlink.U32(flags))
	}
	if p.remove {
		return b
	}
	if !p.preshared.IsZero() {
		b = netlink.AppendAttr(b, peerPresharedKey, p.preshared[:])
	}
	if p.endpoint.IsValid() {
		b = netlink.AppendAttr(b, peerEndpoint, sockaddr(p.endpoint, p.scope))
	}
	if p.keepAlive >= 0 {
		b = netlink.AppendAttr(b, peerKeepAlive, netlink.U16(uint16(p.keepAlive))) //nolint:gosec // G115: 0 to 65535: SetPeerAsRoot checks it
	}
	if len(p.allowed) > 0 {
		var list []byte
		for _, a := range p.allowed {
			a = a.Masked()
			fam := uint16(afInet6)
			if a.Addr().Is4() {
				fam = afInet
			}
			e := netlink.AppendAttr(nil, allowedFamily, netlink.U16(fam))
			e = netlink.AppendAttr(e, allowedAddr, a.Addr().AsSlice())
			e = netlink.AppendAttr(e, allowedMask, []byte{byte(a.Bits())}) //nolint:gosec // G115: a prefix length, 0 to 128
			list = netlink.AppendNested(list, 0, e)
		}
		b = netlink.AppendNested(b, peerAllowedIPs, list)
	}
	return b
}

// sockaddr is ap as a struct sockaddr_in or sockaddr_in6: the family in this
// machine's byte order, the port in the network's.
func sockaddr(ap netip.AddrPort, scope uint32) []byte {
	a := ap.Addr().Unmap()
	if a.Is4() {
		b := make([]byte, 16)
		netlink.Native.PutUint16(b[0:2], afInet)
		binary.BigEndian.PutUint16(b[2:4], ap.Port())
		ip := a.As4()
		copy(b[4:8], ip[:])
		return b
	}
	b := make([]byte, 28)
	netlink.Native.PutUint16(b[0:2], afInet6)
	binary.BigEndian.PutUint16(b[2:4], ap.Port())
	ip := a.As16()
	copy(b[8:24], ip[:])
	netlink.Native.PutUint32(b[24:28], scope)
	return b
}

// parseSockaddr reads what sockaddr writes; a zone is the interface index.
func parseSockaddr(b []byte) netip.AddrPort {
	if len(b) < 4 {
		return netip.AddrPort{}
	}
	port := binary.BigEndian.Uint16(b[2:4])
	switch netlink.Native.Uint16(b[0:2]) {
	case afInet:
		if len(b) >= 8 {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port)
		}
	case afInet6:
		if len(b) >= 28 {
			a := netip.AddrFrom16([16]byte(b[8:24]))
			if s := netlink.Native.Uint32(b[24:28]); s != 0 {
				a = a.WithZone(strconv.FormatUint(uint64(s), 10))
			}
			return netip.AddrPortFrom(a, port)
		}
	}
	return netip.AddrPort{}
}

// parseDevice reads a get reply: one message, or more when the peers do not
// fit in one - each with the device's attributes and the next peers. A peer
// may go on in the next message: the same public key, more allowed networks.
func parseDevice(msgs [][]netlink.Attr) Device {
	var d Device
	for _, m := range msgs {
		for _, a := range m {
			switch a.Type {
			case devIfname:
				d.Name = netlink.String(a.Data)
			case devPublicKey:
				d.Public = key(a.Data)
			case devListenPort:
				d.Listen = int(netlink.Uint16(a.Data))
			case devPeers:
				for _, e := range netlink.ParseAttrs(a.Data) {
					p := parsePeer(netlink.ParseAttrs(e.Data))
					if n := len(d.Peers); n > 0 && d.Peers[n-1].Public == p.Public {
						d.Peers[n-1].Allowed = append(d.Peers[n-1].Allowed, p.Allowed...)
						continue
					}
					d.Peers = append(d.Peers, p)
				}
			}
		}
	}
	return d
}

func parsePeer(attrs []netlink.Attr) Peer {
	var p Peer
	for _, a := range attrs {
		switch a.Type {
		case peerPublicKey:
			p.Public = key(a.Data)
		case peerPresharedKey:
			p.Preshared = !key(a.Data).IsZero()
		case peerEndpoint:
			p.Endpoint = parseSockaddr(a.Data)
		case peerKeepAlive:
			p.KeepAlive = time.Duration(netlink.Uint16(a.Data)) * time.Second
		case peerLastHandshake:
			if len(a.Data) >= 16 {
				sec, nsec := int64(netlink.Native.Uint64(a.Data[0:8])), int64(netlink.Native.Uint64(a.Data[8:16])) //nolint:gosec // G115: the kernel's __kernel_timespec, signed, read back as its bits
				if sec != 0 || nsec != 0 {
					p.LastHandshake = time.Unix(sec, nsec)
				}
			}
		case peerRxBytes:
			p.Received = netlink.Uint64(a.Data)
		case peerTxBytes:
			p.Sent = netlink.Uint64(a.Data)
		case peerAllowedIPs:
			for _, e := range netlink.ParseAttrs(a.Data) {
				if pr, ok := parseAllowed(netlink.ParseAttrs(e.Data)); ok {
					p.Allowed = append(p.Allowed, pr)
				}
			}
		}
	}
	return p
}

func parseAllowed(attrs []netlink.Attr) (netip.Prefix, bool) {
	var ip netip.Addr
	bits := -1
	for _, a := range attrs {
		switch a.Type {
		case allowedAddr:
			ip, _ = netip.AddrFromSlice(a.Data)
		case allowedMask:
			if len(a.Data) > 0 {
				bits = int(a.Data[0])
			}
		}
	}
	if !ip.IsValid() || bits < 0 {
		return netip.Prefix{}, false
	}
	p, err := ip.Prefix(bits)
	return p, err == nil
}

func key(b []byte) Key {
	var k Key
	if len(b) == len(k) {
		copy(k[:], b)
	}
	return k
}
