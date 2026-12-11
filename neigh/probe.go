package neigh

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ProbeAsRoot asks the link who has ip, on the interface with index and hardware
// address mac, and waits up to wait for an answer - asking again a third of the
// way through, as one question or its answer can be lost and "no one has it"
// decides things. An IPv4 probe comes from 0.0.0.0 (RFC 5227); an IPv6
// solicitation comes from src, this machine's address on the interface.
// Answers from mac itself are ignored.
//
// answered says whether anyone answered, and mac the hardware address that
// did; it is nil for an IPv6 answer that did not say.
// It needs root (CAP_NET_RAW).
func ProbeAsRoot(index int, mac net.HardwareAddr, src, ip netip.Addr, wait time.Duration) (who net.HardwareAddr, answered bool, err error) {
	m, err := ProbeAllAsRoot(index, mac, src, []netip.Addr{ip}, wait)
	who, answered = m[ip.Unmap().WithZone("")]
	return who, answered, err
}

// ProbeAllAsRoot asks the link who has each of ips at once, as Probe does one: every
// question sent, then the answers read for up to wait - asking again, a third
// of the way through, for those not answered yet. The map holds an entry for
// each address answered for, keyed by the address unmapped and without a zone;
// it returns early once every one has been. ips may mix IPv4 and IPv6.
// It needs root (CAP_NET_RAW).
func ProbeAllAsRoot(index int, mac net.HardwareAddr, src netip.Addr, ips []netip.Addr, wait time.Duration) (map[netip.Addr]net.HardwareAddr, error) {
	out := map[netip.Addr]net.HardwareAddr{}
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if !ip.IsValid() {
			return out, errInvalid
		}
		if ip = ip.Unmap(); ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip.WithZone(""))
		}
	}
	// The two families are asked at once: one waiting out its unanswered
	// addresses must not use up the other's time.
	deadline := time.Now().Add(wait)
	out4, out6 := map[netip.Addr]net.HardwareAddr{}, map[netip.Addr]net.HardwareAddr{}
	var run4, run6 func(time.Time, time.Duration) error
	var err4, err6 error
	if len(v4) > 0 {
		if run4, err4 = probeARP(index, mac, v4, out4); err4 != nil {
			return out, err4
		}
	}
	if len(v6) > 0 {
		if run6, err6 = probeNS(index, mac, src, v6, out6); err6 != nil {
			if run4 != nil {
				_ = run4(time.Now(), 0) // closes its socket
			}
			return out, err6
		}
	}
	var wg sync.WaitGroup
	if run4 != nil {
		wg.Go(func() { err4 = run4(deadline, wait) })
	}
	if run6 != nil {
		wg.Go(func() { err6 = run6(deadline, wait) })
	}
	wg.Wait()
	maps.Copy(out, out4)
	maps.Copy(out, out6)
	return out, errors.Join(err4, err6)
}

var errInvalid = errors.New("neigh: an address that is not set")
