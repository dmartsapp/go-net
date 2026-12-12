//go:build linux

package route

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
)

// procNet is where the calling thread's network namespace shows in /proc:
// /proc/thread-self/net, which follows a thread that entered another namespace
// (Linux 3.17 and later), or /proc/net - the process's main thread's - before.
func procNet(name string) string {
	if _, err := os.Stat("/proc/thread-self/net"); err == nil {
		return "/proc/thread-self/net/" + name
	}
	return "/proc/net/" + name
}

// Table reads Linux's routing tables from /proc, as any user (Android apps
// built for Android 10 and later are refused): IPv4 routes from
// /proc/net/route, which shows the main table only, and IPv6 routes from
// /proc/net/ipv6_route (absent on a kernel without IPv6), which shows every
// table. Local, anycast, multicast and cached IPv6 entries, and the kernel's
// catch-all reject route, are left out. It reads the calling thread's network
// namespace (Linux 3.17 and later; the process's before), so a goroutine
// locked to a thread in another namespace sees that one's.
//
// The routes come IPv4 first, each family in the kernel's order. It fails
// when a file cannot be read or does not parse.
func Table() ([]Route, error) {
	f, err := os.Open(procNet("route"))
	if err != nil {
		if errors.Is(err, fs.ErrPermission) && runtime.GOOS == "android" {
			return nil, errors.New("could not read /proc/net/route: permission denied (apps built for Android 10 and later may not read it)")
		}
		return nil, fmt.Errorf("could not read /proc/net/route: %w", err)
	}
	routes, err := parseProcRoute(f, binary.NativeEndian)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("could not read /proc/net/route: %w", err)
	}
	f6, err := os.Open(procNet("ipv6_route"))
	if errors.Is(err, fs.ErrNotExist) {
		return routes, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not read /proc/net/ipv6_route: %w", err)
	}
	defer func() { _ = f6.Close() }()
	routes6, err := parseProcIPv6Route(f6)
	if err != nil {
		return nil, fmt.Errorf("could not read /proc/net/ipv6_route: %w", err)
	}
	return append(routes, routes6...), nil
}
