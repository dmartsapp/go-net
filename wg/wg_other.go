//go:build !linux

package wg

import (
	"errors"
	"fmt"
	"runtime"
)

var errUnsupported = fmt.Errorf("wg: WireGuard devices are supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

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
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddAsRoot(name string, key Key, opts ...Option) error { return errUnsupported }

// SetPeerAsRoot adds the peer with public key public to the device name, or
// changes it: what the options give is set, the rest is left as it is
// (Allow, when given, replaces the peer's networks). Routes to the networks
// are added and removed as [Allow] says.
//
// It fails for the zero key, and as each option says, before anything
// changes; if the device does not exist, with an error that wraps
// syscall.ENODEV. If the peer was set but a route could not be added, the
// peer stays set and the error says which route. It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func SetPeerAsRoot(name string, public Key, opts ...PeerOption) error { return errUnsupported }

// RemovePeerAsRoot removes the peer with public key public from the device
// name, and the routes through the device to the networks it was allowed. A
// peer the device does not have is no error. If the device does not exist,
// the error wraps syscall.ENODEV. It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func RemovePeerAsRoot(name string, public Key) error { return errUnsupported }

// ShowAsRoot is the device name: its public key, port and peers, each with its
// endpoint, networks, keepalive, last handshake and the bytes sent each way.
// Peers come in the kernel's order. A link-local endpoint carries its
// interface's name as its zone. If the device does not exist (or is not a
// WireGuard device), the error wraps syscall.ENODEV. It needs root
// (CAP_NET_ADMIN): the kernel shows WireGuard devices to root only.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func ShowAsRoot(name string) (Device, error) { return Device{}, errUnsupported }

// DeleteAsRoot removes the device name, with its addresses, its peers and
// every route through it; the private key goes with it. A device that does
// not exist is an error, from go-net/iface. It needs root (CAP_NET_ADMIN); without it the error wraps syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func DeleteAsRoot(name string) error { return errUnsupported }
