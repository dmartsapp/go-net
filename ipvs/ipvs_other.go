//go:build !linux

package ipvs

import (
	"errors"
	"fmt"
	"runtime"
)

var errUnsupported = fmt.Errorf("ipvs: IPVS is in the Linux kernel only, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// Conn is IPVS in a network namespace. On this system (not Linux) there is
// none: OpenAsRoot fails, and every method of a Conn returns an error that
// wraps errors.ErrUnsupported.
type Conn struct{}

// OpenAsRoot finds IPVS's generic netlink family and returns a [Conn]. The
// ip_vs module must be loaded (modprobe ip_vs; the error says so, and wraps
// syscall.ENOENT, when it is not). The family is looked up once per process,
// the first time, and a failure is remembered too: load the module before the
// first call. It needs root (CAP_NET_ADMIN, in the initial user namespace).
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func OpenAsRoot() (*Conn, error) { return nil, errUnsupported }

// AddService creates a virtual service. It fails with syscall.EEXIST if the
// service (address, protocol and port) is there, and with syscall.ENOENT if
// the Scheduler is one the kernel does not have (each is a module:
// ip_vs_rr, ip_vs_wlc, ...; most load on demand). Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) AddService(s Service) error { return errUnsupported }

// UpdateService changes a service's scheduler and persistence; s's Addr,
// Protocol and Port say which service. Fields left zero are set to their
// defaults (a Scheduler of "" is wlc, a Persistence of 0 turns persistence
// off), not kept. It fails with syscall.ESRCH if there is no such service,
// and syscall.ENOENT for an unknown scheduler. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) UpdateService(s Service) error { return errUnsupported }

// DelService removes a virtual service and its destinations. s's Addr, Protocol and Port say which; a
// service that is not there is fine (nil). Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) DelService(s Service) error { return errUnsupported }

// AddDest adds a destination to a service. It fails with syscall.EEXIST if the
// destination (address and port) is there, syscall.ESRCH if the service is
// not, and syscall.EINVAL for a destination of the other address family with
// DirectRoute or Masquerade (only Tunnel crosses families). A Forward method
// other than the three fails before anything is sent. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) AddDest(s Service, d Dest) error { return errUnsupported }

// UpdateDest changes a destination's weight and forwarding method; d's Addr
// and Port say which destination. Weight is set as given, 0 included (to
// drain it). It fails with syscall.ENOENT if there is no such destination,
// syscall.ESRCH if no such service. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) UpdateDest(s Service, d Dest) error { return errUnsupported }

// DelDest removes a destination from a service. What becomes of its
// connections in progress is the net.ipv4.vs.expire_nodest_conn sysctl's to
// say; to let them finish, set Weight 0 with UpdateDest first and remove it
// once Stats.Active reaches 0. d's Addr and Port say which; one that is not there is fine
// (nil). Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) DelDest(s Service, d Dest) error { return errUnsupported }

// Services lists every virtual service of this namespace, in the kernel's
// order, with Scheduler and Persistence as set (Persistence 0 when off).
// Firewall-mark services, which this package does not make, are left out.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) Services() ([]Service, error) { return nil, errUnsupported }

// Dests lists a service's destinations, with their counters, in the kernel's
// order. A service that does not exist gives no destinations and no error.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) Dests(s Service) ([]Dest, error) { return nil, errUnsupported }

// Flush removes every virtual service of this namespace and their
// destinations, as ipvsadm -C does. Synchronisation daemons keep running.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) Flush() error { return errUnsupported }

// AddDaemon starts a synchronisation daemon. One master and one backup may run
// in a namespace (at once, on one interface or two), each once: starting one
// that runs fails with syscall.EEXIST. Interface must exist, be up and take
// multicast (loopback and dummy interfaces do not); the kernel refuses
// another with syscall.EINVAL. Master and backup must use the same SyncID to
// understand each other. Kernel errors are wrapped with what was being done, so errors.Is finds the
// errno.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) AddDaemon(d Daemon) error { return errUnsupported }

// DelDaemon stops the master (master true), or the backup; one that is not
// running is fine (nil).
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) DelDaemon(master bool) error { return errUnsupported }

// Daemons lists the synchronisation daemons running in this namespace: none,
// or the master and the backup, each with its interface and sync ID.
//
// On this system (not Linux) it does nothing and returns an error that wraps
// errors.ErrUnsupported.
func (c *Conn) Daemons() ([]Daemon, error) { return nil, errUnsupported }
