//go:build !linux

package route

import (
	"errors"
	"fmt"
	"runtime"
)

var errChanges = fmt.Errorf("route: changing the routing table is supported on Linux only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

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
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func AddAsRoot(r Route) error { return errChanges }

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
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func ReplaceAsRoot(r Route) error { return errChanges }

// DeleteAsRoot removes the route r describes from the main routing table, as
// ip route del does: the kernel matches Prefix, and Gateway, Interface and
// Metric where they are given, so a route can be removed by its prefix alone.
// It fails with syscall.ESRCH if no route matches. Prefix is required; the
// rest is built as for [AddAsRoot]. It needs root (CAP_NET_ADMIN); without it the error is syscall.EPERM.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func DeleteAsRoot(r Route) error { return errChanges }
