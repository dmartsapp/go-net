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

// Table reads Linux's routing tables from /proc: IPv4 from
// /proc/net/route, IPv6 from /proc/net/ipv6_route (absent on a kernel without
// IPv6), of the calling thread's network namespace. Any user may read them
// (Android apps may be refused).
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
