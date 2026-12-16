//go:build linux

package ipvs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/netlink"
)

// IPVS's generic netlink interface (include/uapi/linux/ip_vs.h).
const (
	cmdNewService = 1
	cmdSetService = 2
	cmdDelService = 3
	cmdGetService = 4
	cmdNewDest    = 5
	cmdSetDest    = 6
	cmdDelDest    = 7
	cmdGetDest    = 8
	cmdNewDaemon  = 9
	cmdDelDaemon  = 10
	cmdGetDaemon  = 11
	cmdFlush      = 17

	attrService = 1
	attrDest    = 2
	attrDaemon  = 3

	daemonState    = 1 // u32: stateMaster or stateBackup
	daemonMcastIfn = 2 // the interface's name
	daemonSyncID   = 3 // u32
	stateMaster    = 1 // IP_VS_STATE_MASTER
	stateBackup    = 2 // IP_VS_STATE_BACKUP

	svcAF        = 1
	svcProtocol  = 2
	svcAddr      = 3
	svcPort      = 4
	svcFwmark    = 5
	svcSchedName = 6
	svcFlags     = 7
	svcTimeout   = 8
	svcNetmask   = 9

	svcFlagPersistent = 0x0001 // IP_VS_SVC_F_PERSISTENT

	destAddr       = 1
	destPort       = 2
	destFwdMethod  = 3
	destWeight     = 4
	destUThresh    = 5
	destLThresh    = 6
	destActive     = 7 // IPVS_DEST_ATTR_ACTIVE_CONNS
	destInactive   = 8 // IPVS_DEST_ATTR_INACT_CONNS
	destPersist    = 9 // IPVS_DEST_ATTR_PERSIST_CONNS
	destAddrFamily = 11
	destStats64    = 12
	destTunType    = 13

	statsConns   = 1
	statsInPkts  = 2
	statsOutPkts = 3
	statsInByte  = 4
	statsOutByte = 5

	fwdMasq        = 0 // IP_VS_CONN_F_MASQ
	fwdTunnel      = 2 // IP_VS_CONN_F_TUNNEL
	fwdDirectRoute = 3 // IP_VS_CONN_F_DROUTE
	fwdMask        = 7 // IP_VS_CONN_F_FWD_MASK
	tunTypeIPIP    = 0 // IP_VS_CONN_F_TUNNEL_TYPE_IPIP
)

var (
	family     netlink.Genl
	familyErr  error
	familyOnce sync.Once
)

// Conn is IPVS in the calling thread's network namespace, as [OpenAsRoot]
// returns it. It holds only the family's id: each call opens a socket of its
// own, so a Conn may be used from several goroutines and needs no closing.
// Every method needs root (CAP_NET_ADMIN); IPVS refuses even listings
// otherwise. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
type Conn struct{ g netlink.Genl }

// OpenAsRoot finds IPVS's generic netlink family and returns a [Conn]. The
// ip_vs module must be loaded (modprobe ip_vs; the error says so, and wraps
// syscall.ENOENT, when it is not). The family is looked up once per process,
// the first time, and a failure is remembered too: load the module before the
// first call. It needs root (CAP_NET_ADMIN, in the initial user namespace).
func OpenAsRoot() (*Conn, error) {
	familyOnce.Do(func() { family, familyErr = netlink.GenlFamily("IPVS", 1) })
	if familyErr != nil {
		return nil, fmt.Errorf("ipvs: IPVS is not available (is the ip_vs module loaded?): %w", familyErr)
	}
	return &Conn{g: family}, nil
}

func af(a netip.Addr) uint16 {
	if a.Unmap().Is4() {
		return syscall.AF_INET
	}
	return syscall.AF_INET6
}

func be16(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

func addr16(a netip.Addr) []byte {
	b := make([]byte, 16)
	copy(b, a.Unmap().AsSlice())
	return b
}

func addrFrom(fam uint16, raw []byte) netip.Addr {
	if fam == syscall.AF_INET && len(raw) >= 4 {
		return netip.AddrFrom4([4]byte(raw[:4]))
	}
	if len(raw) >= 16 {
		return netip.AddrFrom16([16]byte(raw[:16]))
	}
	return netip.Addr{}
}

// serviceAttrs identifies a service; full adds what creating one needs.
func serviceAttrs(s Service, full bool) []byte {
	var b []byte
	b = netlink.AppendAttr(b, svcAF, netlink.U16(af(s.Addr)))
	b = netlink.AppendAttr(b, svcProtocol, netlink.U16(s.Protocol))
	b = netlink.AppendAttr(b, svcAddr, addr16(s.Addr))
	b = netlink.AppendAttr(b, svcPort, be16(s.Port))
	if full {
		sched := s.Scheduler
		if sched == "" {
			sched = "wlc"
		}
		var flags uint32
		var timeout uint32
		if p := s.Persistence / time.Second; p > 0 {
			timeout = uint32(min(p, math.MaxUint32)) //nolint:gosec // G115: 1 to MaxUint32, bounded here
		}
		if timeout > 0 {
			flags |= svcFlagPersistent
		}
		b = netlink.AppendAttr(b, svcSchedName, netlink.CString(sched))
		b = netlink.AppendAttr(b, svcFlags, append(netlink.U32(flags), netlink.U32(^uint32(0))...)) // the flags, and the mask of those set
		b = netlink.AppendAttr(b, svcTimeout, netlink.U32(timeout))
		mask := ^uint32(0)
		if af(s.Addr) == syscall.AF_INET6 {
			mask = 128
		}
		b = netlink.AppendAttr(b, svcNetmask, netlink.U32(mask))
	}
	return netlink.AppendNested(nil, attrService, b)
}

func destAttrs(d Dest) []byte {
	var b []byte
	b = netlink.AppendAttr(b, destAddr, addr16(d.Addr))
	b = netlink.AppendAttr(b, destPort, be16(d.Port))
	switch d.Forward {
	case Tunnel:
		b = netlink.AppendAttr(b, destFwdMethod, netlink.U32(fwdTunnel))
		b = netlink.AppendAttr(b, destTunType, []byte{tunTypeIPIP})
	case Masquerade:
		b = netlink.AppendAttr(b, destFwdMethod, netlink.U32(fwdMasq))
	default:
		b = netlink.AppendAttr(b, destFwdMethod, netlink.U32(fwdDirectRoute))
	}
	b = netlink.AppendAttr(b, destWeight, netlink.U32(d.Weight))
	b = netlink.AppendAttr(b, destUThresh, netlink.U32(0))
	b = netlink.AppendAttr(b, destLThresh, netlink.U32(0))
	b = netlink.AppendAttr(b, destAddrFamily, netlink.U16(af(d.Addr)))
	return netlink.AppendNested(nil, attrDest, b)
}

var errMethod = errors.New("ipvs: an unknown forwarding method")

// AddService creates a virtual service. It fails with syscall.EEXIST if the
// service (address, protocol and port) is there, and with syscall.ENOENT if
// the Scheduler is one the kernel does not have (each is a module:
// ip_vs_rr, ip_vs_wlc, ...; most load on demand). Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) AddService(s Service) error {
	s = s.norm()
	_, err := c.g.Do(cmdNewService, false, serviceAttrs(s, true))
	return wrap("adding the IPVS service "+s.Key(), err)
}

// UpdateService changes a service's scheduler and persistence; s's Addr,
// Protocol and Port say which service. Fields left zero are set to their
// defaults (a Scheduler of "" is wlc, a Persistence of 0 turns persistence
// off), not kept. It fails with syscall.ESRCH if there is no such service,
// and syscall.ENOENT for an unknown scheduler. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) UpdateService(s Service) error {
	s = s.norm()
	_, err := c.g.Do(cmdSetService, false, serviceAttrs(s, true))
	return wrap("changing the IPVS service "+s.Key(), err)
}

// DelService removes a virtual service and its destinations. s's Addr, Protocol and Port say which; a
// service that is not there is fine (nil). Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) DelService(s Service) error {
	s = s.norm()
	_, err := c.g.Do(cmdDelService, false, serviceAttrs(s, false))
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return wrap("removing the IPVS service "+s.Key(), err)
}

// AddDest adds a destination to a service. It fails with syscall.EEXIST if the
// destination (address and port) is there, syscall.ESRCH if the service is
// not, and syscall.EINVAL for a destination of the other address family with
// DirectRoute or Masquerade (only Tunnel crosses families). A Forward method
// other than the three fails before anything is sent. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) AddDest(s Service, d Dest) error {
	s = s.norm()
	d = d.norm(s)
	if d.Forward > Masquerade {
		return errMethod
	}
	_, err := c.g.Do(cmdNewDest, false, append(serviceAttrs(s, false), destAttrs(d)...))
	return wrap(fmt.Sprintf("adding %s to the IPVS service %s", netip.AddrPortFrom(d.Addr, d.Port), s.Key()), err)
}

// UpdateDest changes a destination's weight and forwarding method; d's Addr
// and Port say which destination. Weight is set as given, 0 included (to
// drain it). It fails with syscall.ENOENT if there is no such destination,
// syscall.ESRCH if no such service. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) UpdateDest(s Service, d Dest) error {
	s = s.norm()
	d = d.norm(s)
	if d.Forward > Masquerade {
		return errMethod
	}
	_, err := c.g.Do(cmdSetDest, false, append(serviceAttrs(s, false), destAttrs(d)...))
	return wrap(fmt.Sprintf("changing %s in the IPVS service %s", netip.AddrPortFrom(d.Addr, d.Port), s.Key()), err)
}

// DelDest removes a destination from a service. What becomes of its
// connections in progress is the net.ipv4.vs.expire_nodest_conn sysctl's to
// say; to let them finish, set Weight 0 with UpdateDest first and remove it
// once Stats.Active reaches 0. d's Addr and Port say which; one that is not there is fine
// (nil). Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) DelDest(s Service, d Dest) error {
	s = s.norm()
	d = d.norm(s)
	_, err := c.g.Do(cmdDelDest, false, append(serviceAttrs(s, false), destAttrs(d)...))
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return wrap(fmt.Sprintf("removing %s from the IPVS service %s", netip.AddrPortFrom(d.Addr, d.Port), s.Key()), err)
}

// Flush removes every virtual service of this namespace and their
// destinations, as ipvsadm -C does. Synchronisation daemons keep running.
func (c *Conn) Flush() error {
	_, err := c.g.Do(cmdFlush, false, nil)
	return wrap("flushing IPVS", err)
}

// Services lists every virtual service of this namespace, in the kernel's
// order, with Scheduler and Persistence as set (Persistence 0 when off).
// Firewall-mark services, which this package does not make, are left out.
func (c *Conn) Services() ([]Service, error) {
	msgs, err := c.g.Do(cmdGetService, true, nil)
	if err != nil {
		return nil, wrap("listing IPVS services", err)
	}
	var out []Service
	for _, m := range msgs {
		for _, a := range m {
			if a.Type&^netlink.Nested != attrService {
				continue
			}
			if s, ok := parseService(a.Data); ok {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

func parseService(b []byte) (Service, bool) {
	var s Service
	var fam uint16
	var raw []byte
	var flags uint32
	var timeout uint32
	for _, f := range netlink.ParseAttrs(b) {
		switch f.Type &^ netlink.Nested {
		case svcAF:
			fam = netlink.Uint16(f.Data)
		case svcProtocol:
			s.Protocol = netlink.Uint16(f.Data)
		case svcAddr:
			raw = f.Data
		case svcPort:
			if len(f.Data) >= 2 {
				s.Port = binary.BigEndian.Uint16(f.Data)
			}
		case svcSchedName:
			s.Scheduler = netlink.String(f.Data)
		case svcFlags:
			flags = netlink.Uint32(f.Data)
		case svcTimeout:
			timeout = netlink.Uint32(f.Data)
		case svcFwmark:
			return Service{}, false
		}
	}
	if flags&svcFlagPersistent != 0 {
		s.Persistence = time.Duration(timeout) * time.Second
	}
	s.Addr = addrFrom(fam, raw)
	return s, s.Addr.IsValid()
}

// Dests lists a service's destinations, with their counters, in the kernel's
// order. A service that does not exist gives no destinations and no error.
func (c *Conn) Dests(s Service) ([]Dest, error) {
	s = s.norm()
	msgs, err := c.g.Do(cmdGetDest, true, serviceAttrs(s, false))
	if err != nil {
		return nil, wrap("listing the destinations of "+s.Key(), err)
	}
	var out []Dest
	for _, m := range msgs {
		for _, a := range m {
			if a.Type&^netlink.Nested != attrDest {
				continue
			}
			if d, ok := parseDest(a.Data, af(s.Addr)); ok {
				out = append(out, d)
			}
		}
	}
	return out, nil
}

func parseDest(b []byte, fam uint16) (Dest, bool) {
	var d Dest
	var raw []byte
	for _, f := range netlink.ParseAttrs(b) {
		switch f.Type &^ netlink.Nested {
		case destAddr:
			raw = f.Data
		case destPort:
			if len(f.Data) >= 2 {
				d.Port = binary.BigEndian.Uint16(f.Data)
			}
		case destWeight:
			d.Weight = netlink.Uint32(f.Data)
		case destFwdMethod:
			switch netlink.Uint32(f.Data) & fwdMask {
			case fwdTunnel:
				d.Forward = Tunnel
			case fwdDirectRoute:
				d.Forward = DirectRoute
			default:
				d.Forward = Masquerade
			}
		case destAddrFamily:
			fam = netlink.Uint16(f.Data)
		case destActive:
			d.Stats.Active = netlink.Uint32(f.Data)
		case destInactive:
			d.Stats.Inactive = netlink.Uint32(f.Data)
		case destPersist:
			d.Stats.Persistent = netlink.Uint32(f.Data)
		case destStats64:
			for _, st := range netlink.ParseAttrs(f.Data) {
				v := netlink.Uint64(st.Data)
				switch st.Type {
				case statsConns:
					d.Stats.Conns = v
				case statsInPkts:
					d.Stats.Packets = v
				case statsOutPkts:
					d.Stats.OutPackets = v
				case statsInByte:
					d.Stats.Bytes = v
				case statsOutByte:
					d.Stats.OutBytes = v
				}
			}
		}
	}
	d.Addr = addrFrom(fam, raw)
	return d, d.Addr.IsValid()
}

func daemonAttrs(d Daemon, full bool) []byte {
	state := uint32(stateBackup)
	if d.Master {
		state = stateMaster
	}
	b := netlink.AppendAttr(nil, daemonState, netlink.U32(state))
	if full {
		b = netlink.AppendAttr(b, daemonMcastIfn, netlink.CString(d.Interface))
		b = netlink.AppendAttr(b, daemonSyncID, netlink.U32(d.SyncID))
	}
	return netlink.AppendNested(nil, attrDaemon, b)
}

// AddDaemon starts a synchronisation daemon. One master and one backup may run
// in a namespace (at once, on one interface or two), each once: starting one
// that runs fails with syscall.EEXIST. Interface must exist, be up and take
// multicast (loopback and dummy interfaces do not); the kernel refuses
// another with syscall.EINVAL. Master and backup must use the same SyncID to
// understand each other. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
func (c *Conn) AddDaemon(d Daemon) error {
	_, err := c.g.Do(cmdNewDaemon, false, daemonAttrs(d, true))
	return wrap(fmt.Sprintf("starting the IPVS sync %s on %s", d.Role(), d.Interface), err)
}

// DelDaemon stops the master (master true), or the backup; one that is not
// running is fine (nil).
func (c *Conn) DelDaemon(master bool) error {
	_, err := c.g.Do(cmdDelDaemon, false, daemonAttrs(Daemon{Master: master}, false))
	if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return wrap("stopping the IPVS sync "+Daemon{Master: master}.Role(), err)
}

// Daemons lists the synchronisation daemons running in this namespace: none,
// or the master and the backup, each with its interface and sync ID.
func (c *Conn) Daemons() ([]Daemon, error) {
	msgs, err := c.g.Do(cmdGetDaemon, true, nil)
	if err != nil {
		return nil, wrap("listing the IPVS sync daemons", err)
	}
	var out []Daemon
	for _, m := range msgs {
		for _, a := range m {
			if a.Type&^netlink.Nested != attrDaemon {
				continue
			}
			var d Daemon
			for _, f := range netlink.ParseAttrs(a.Data) {
				switch f.Type {
				case daemonState:
					d.Master = netlink.Uint32(f.Data) == stateMaster
				case daemonMcastIfn:
					d.Interface = netlink.String(f.Data)
				case daemonSyncID:
					d.SyncID = netlink.Uint32(f.Data)
				}
			}
			out = append(out, d)
		}
	}
	return out, nil
}

func wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("ipvs: %s: %w", what, err)
}
