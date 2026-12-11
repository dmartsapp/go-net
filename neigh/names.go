//go:build linux || windows

package neigh

import "net"

// names maps interface indexes to names.
func names() map[int]string {
	m := map[int]string{}
	if list, err := net.Interfaces(); err == nil {
		for _, ifc := range list {
			m[ifc.Index] = ifc.Name
		}
	}
	return m
}
