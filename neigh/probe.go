package neigh

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ProbeAsRoot asks the link who has ip, and waits up to wait for an answer -
// asking again a third of the way through, as one question or its answer can
// be lost and "no one has it" decides things. An IPv4 probe comes from 0.0.0.0
// (RFC 5227); an IPv6 solicitation from Source, or an address of the
// interface. The interface is the one the system sends to ip through, unless
// On says; answers from its own MAC (or MAC's) are ignored.
//
// answered says whether anyone answered, and who the hardware address that
// did; it is nil for an IPv6 answer that did not say.
// It needs root (CAP_NET_RAW).
func ProbeAsRoot(ip netip.Addr, wait time.Duration, opts ...Option) (who net.HardwareAddr, answered bool, err error) {
	m, err := ProbeAllAsRoot([]netip.Addr{ip}, wait, opts...)
	who, answered = m[ip.Unmap().WithZone("")]
	return who, answered, err
}

// ProbeAllAsRoot asks the link who has each of ips at once, as ProbeAsRoot
// does one: every question sent, then the answers read for up to wait -
// asking again, a third of the way through, for those not answered yet. ips
// may mix IPv4 and IPv6, and interfaces: each is asked on its own. The map
// holds an entry for each address answered for, keyed by the address unmapped
// and without a zone; it returns early once every one has been.
// It needs root (CAP_NET_RAW).
func ProbeAllAsRoot(ips []netip.Addr, wait time.Duration, opts ...Option) (map[netip.Addr]net.HardwareAddr, error) {
	out := map[netip.Addr]net.HardwareAddr{}
	for _, ip := range ips {
		if !ip.IsValid() {
			return out, errInvalid
		}
	}
	if err := unsupported(); err != nil {
		return out, err
	}
	s := options(opts)
	type group struct {
		ifc    *net.Interface
		v4, v6 []netip.Addr
	}
	var groups []*group
	byIndex := map[int]*group{}
	for _, ip := range ips {
		ifc, err := link(ip, s.on)
		if err != nil {
			return out, err
		}
		g := byIndex[ifc.Index]
		if g == nil {
			g = &group{ifc: ifc}
			byIndex[ifc.Index] = g
			groups = append(groups, g)
		}
		if ip = ip.Unmap().WithZone(""); ip.Is4() {
			g.v4 = append(g.v4, ip)
		} else {
			g.v6 = append(g.v6, ip)
		}
	}
	// Every socket is opened here, on the caller's thread - so in its network
	// namespace - and every family on every interface asked at once: one
	// waiting out its unanswered addresses must not use up another's time.
	type run struct {
		f   func(time.Time, time.Duration) error
		out map[netip.Addr]net.HardwareAddr
	}
	var runs []run
	stop := func() {
		for _, r := range runs {
			_ = r.f(time.Now(), 0) // closes its socket
		}
	}
	for _, g := range groups {
		mac, err := s.hardwareOf(g.ifc)
		if err != nil {
			stop()
			return out, err
		}
		if len(g.v4) > 0 {
			m := map[netip.Addr]net.HardwareAddr{}
			f, err := probeARP(g.ifc.Index, mac, g.v4, m)
			if err != nil {
				stop()
				return out, err
			}
			runs = append(runs, run{f, m})
		}
		if len(g.v6) > 0 {
			src, err := s.sourceOf(g.ifc)
			if err != nil {
				stop()
				return out, err
			}
			m := map[netip.Addr]net.HardwareAddr{}
			f, err := probeNS(g.ifc.Index, mac, src, g.v6, m)
			if err != nil {
				stop()
				return out, err
			}
			runs = append(runs, run{f, m})
		}
	}
	deadline := time.Now().Add(wait)
	errs := make([]error, len(runs))
	var wg sync.WaitGroup
	for i, r := range runs {
		wg.Go(func() { errs[i] = r.f(deadline, wait) })
	}
	wg.Wait()
	for _, r := range runs {
		maps.Copy(out, r.out)
	}
	return out, errors.Join(errs...)
}

var errInvalid = errors.New("neigh: an address that is not set")
