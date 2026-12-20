// Package multipath reads the paths from this machine to its SAN storage, as
// any user, sending nothing: the ports on both ends of each path, the devices
// each path reaches, which of those are the same device reached more than
// once, which paths are down, and what errors they have counted.
//
// The paths may run over Fibre Channel, iSCSI (the sessions the machine
// already has: nothing logs in), SAS, or NVMe over fabrics (TCP, FC, RDMA,
// loop). A device reached over several paths is recognised by its own
// identifier - for SCSI, the logical unit's designator in VPD page 0x83, the
// same on every path; for NVMe, its NGUID, EUI-64 or UUID - never by the names
// the system gives each path. Without one, it is matched by vendor, model and
// serial number, and says so.
//
//	t, err := multipath.List()
//	if err != nil {
//		return err
//	}
//	for _, d := range t.Devices {
//		fmt.Println(d.ID, d.Type, len(d.Paths), "paths,", d.Usable, "usable,", d.Independent, "independent")
//		for _, p := range d.Problems {
//			fmt.Println("  ", p.Text)
//		}
//	}
//
// It is the kernel's view, read from sysfs, and only as fresh as the kernel's
// own: no command goes to a device, nothing under /dev is opened. The kernel
// forgets some of what it lost - a Fibre Channel path's devices go after the
// remote port's dev_loss_tmo, though the port stays listed as "Not Present";
// a SAS path's go at once - so a device on one path now may have lost others.
//
// Third-party multipath drivers (PowerPath and the like) are not read. The
// system's own multipath layer - Linux dm-multipath, NVMe's native
// multipathing - only names a device ([Device.Label]).
//
// It reads Linux. On other systems [List] returns an error that wraps
// errors.ErrUnsupported, unless [Root] points it at a copy of a Linux
// machine's /sys.
package multipath

import (
	"errors"
	"fmt"
	"runtime"
	"time"
)

// Topology is what [List] found: this machine's ports, the remote ports they
// reach, the devices behind them with their paths, and the problems that are
// not one device's.
type Topology struct {
	// Ports are this machine's ends of the paths: Fibre Channel and SAS host
	// ports, iSCSI sessions' local ends, NVMe controllers' host ends.
	Ports []Port

	// Remotes are the storage's ends: Fibre Channel remote ports (those the
	// kernel still remembers after losing them too), iSCSI sessions, SAS end
	// devices, NVMe controllers.
	Remotes []Remote

	// Devices are the devices, each once, with every path to it.
	Devices []Device

	// Problems are those of ports and remote ports: a port that is down, a
	// remote port that is lost. Each device's own are in its Problems.
	// Errors are not among them: see [Grown].
	Problems []Problem
}

// Transport is what a path runs over.
type Transport string

// The transports. Local is a device attached to this machine itself - ATA,
// virtio, USB, PCIe NVMe, and software such as scsi_debug and LIO's tcm_loop
// - which [List] leaves out unless it is given [IncludeLocal].
const (
	FC       Transport = "fc"
	ISCSI    Transport = "iscsi"
	SAS      Transport = "sas"
	NVMeTCP  Transport = "nvme-tcp"
	NVMeFC   Transport = "nvme-fc"
	NVMeRDMA Transport = "nvme-rdma"
	NVMeLoop Transport = "nvme-loop"
	Local    Transport = "local"
)

// Port is this machine's end of one or more paths.
type Port struct {
	// Transport is what its paths run over.
	Transport Transport

	// Host is the kernel's name for it: the SCSI host ("host3") for Fibre
	// Channel, iSCSI and SAS; the controller ("nvme1") for NVMe.
	Host string

	// Name is the name the other end knows it by: the port's WWPN (Fibre
	// Channel, as 21:00:00:24:ff:3a:4b:5c), the initiator's IQN (iSCSI), the
	// HBA's SAS address, the host NQN (NVMe). "" when the system does not say.
	Name string

	// Node is the port's WWNN (Fibre Channel); "" otherwise.
	Node string

	// Address is the local network address its paths leave from (iSCSI,
	// NVMe/TCP: the source address; NVMe/FC: the host port's WWNs), when the
	// system says.
	Address string

	// State is the port's state as the kernel words it: "Online", "Linkdown",
	// "Offline", ... (Fibre Channel); "" for the others, whose state is their
	// remote's.
	State string

	// Speed is the link's speed as the kernel words it ("16 Gbit"), for Fibre
	// Channel; "" otherwise.
	Speed string

	// Fabric is the name of the Fibre Channel fabric the port is logged in to;
	// "" when unknown or point to point.
	Fabric string

	// Card is the PCI address of the card the port is on (0000:05:00.1), or
	// of the network card an iSCSI or NVMe/TCP path leaves through; "" when
	// unknown. Ports on functions of one PCI device are on one card.
	Card string

	// Counters are the Fibre Channel link's error counters, read only with
	// [Detailed] - reading them makes the HBA's driver ask the card; nil
	// otherwise.
	Counters *LinkCounters
}

// LinkCounters are a Fibre Channel port's link error counters, as the card
// keeps them since it last reset them. A counter the card does not keep is -1.
// A link counts some of these each time it comes up, so a total above zero is
// no fault; [Grown] says which grew between two reads.
type LinkCounters struct {
	LinkFailures            int64
	LossOfSync              int64
	LossOfSignal            int64
	PrimitiveSequenceErrors int64
	InvalidTxWords          int64
	InvalidCRCs             int64
	ErrorFrames             int64
	DumpedFrames            int64
	CongestionWarnings      int64
	CongestionAlarms        int64

	// Since is how long the card has been counting; 0 when it does not say.
	Since time.Duration
}

// Remote is the storage's end of a path, as this machine sees it.
type Remote struct {
	// Transport is what it is reached over.
	Transport Transport

	// ID is the kernel's name for it: "rport-3:0-1" (Fibre Channel),
	// "session2" (iSCSI), "end_device-2:0:1" (SAS), "nvme1" (NVMe).
	ID string

	// Port is the [Port.Host] it is reached through.
	Port string

	// Name is its name: the remote port's WWPN (Fibre Channel), the target's
	// IQN (iSCSI), its SAS address, the subsystem's NQN (NVMe).
	Name string

	// Node is the remote port's WWNN (Fibre Channel); "" otherwise.
	Node string

	// Address is where it is: the Fibre Channel port ID (0x010200), the iSCSI
	// portal (10.10.1.10:3260), the NVMe transport address
	// (traddr=10.10.1.10,trsvcid=4420).
	Address string

	// Roles are a Fibre Channel remote port's roles ("FCP Target"); ""
	// otherwise.
	Roles string

	// State is its state as the kernel words it: "Online", "Blocked",
	// "Not Present", "Marginal" (Fibre Channel); "LOGGED_IN", "FAILED",
	// "FREE" (iSCSI); "live", "connecting", "resetting", ... (NVMe); "" for
	// SAS.
	State string
}

// Path is one way to a device: through one of this machine's ports, to one
// remote port, to one logical unit or namespace.
type Path struct {
	// Device is the system's name for the device on this path: "sdc", "st0",
	// "ch0", "sg4", "nvme1c2n1".
	Device string

	// Address is the kernel's address of it: H:C:T:L for SCSI ("3:0:1:5"),
	// controller/namespace ID for NVMe ("nvme1/1").
	Address string

	// Transport is what it runs over.
	Transport Transport

	// Host is the [Port.Host] it leaves through; From is that port's
	// [Port.Name].
	Host string
	From string

	// Remote is the [Remote.ID] it reaches; To is that remote's [Remote.Name].
	Remote string
	To     string

	// State is the device's state on this path as the kernel words it:
	// "running", "offline", "blocked", "transport-offline", ... (SCSI); the
	// controller's "live", "connecting", ... (NVMe).
	State string

	// Access is the path's access state when the storage reports one (ALUA,
	// ANA): "active/optimized", "active/non-optimized", "standby",
	// "unavailable", "transitioning", "offline" (SCSI); "optimized",
	// "non-optimized", "inaccessible", "persistent-loss", "change" (NVMe).
	Access string

	// Preferred is set when the storage names this path preferred (ALUA).
	Preferred bool

	// Usable is set when I/O can go this way now: the device is running and
	// the path is active.
	Usable bool

	// Standby is set for a path that works but that the storage keeps in
	// reserve (standby, transitioning): not usable now, and not a fault.
	Standby bool

	// IOErrors and Timeouts are the commands that ended in an error and that
	// timed out on this path since the kernel found it (SCSI; 0 for NVMe).
	// They include the kernel's own probing - a command the device does not
	// support, a drive with no medium - so a total above zero is no fault;
	// [Grown] says which grew between two reads.
	IOErrors int64
	Timeouts int64
}

// Device is one device - a disk, a tape drive, a changer, ... - with every
// path to it.
type Device struct {
	// ID is the device's own identifier, as the kernel writes it: naa.<hex>,
	// eui.<hex>, t10.<text>, or a SCSI name string (SCSI); eui.<hex>,
	// uuid.<uuid>, nvme.<...> (NVMe). "" when it has none.
	ID string

	// Match is how its paths were found to be one device.
	Match Match

	// Type is what kind of device it is.
	Type Type

	// Label is the name the system's own multipath layer gives it: the
	// dm-multipath map's name ("mpatha"), or NVMe's multipath device
	// ("nvme1n1"); "" when there is none. Third-party drivers are not read.
	Label string

	// Paths are every path to it, in address order.
	Paths []Path

	// Usable is how many paths can carry I/O now; Standby how many work but
	// are kept in reserve.
	Usable  int
	Standby int

	// Independent is how many of its working paths (usable or standby) share
	// no card and, for Fibre Channel, no fabric: two paths through one
	// dual-port card are two paths but one point of failure.
	Independent int

	// Problems are what is wrong with it, if anything.
	Problems []Problem

	// Vendor, Model, Revision and Serial are what the device reports of
	// itself, and Size its capacity in bytes (disks); read only with
	// [Detailed], "" or 0 otherwise.
	Vendor   string
	Model    string
	Revision string
	Serial   string
	Size     int64
}

// Match is how a device's paths were found to be one device.
type Match string

// ByID is a match by the device's own identifier. BySerial, when the device
// has none, is by vendor, model and serial number together - weaker, since a
// device may report a serial number that is not unique. Unmatched is a device
// with neither: it cannot be told whether it is on other paths, so each of its
// paths is a Device of its own.
const (
	ByID      Match = "id"
	BySerial  Match = "serial"
	Unmatched Match = "none"
)

// Type is a device's kind, from the SCSI peripheral device type it reports
// (NVMe namespaces are disks). A type without a name here is "type 0xNN".
type Type string

// The device types.
const (
	Disk            Type = "disk"
	Tape            Type = "tape"
	Printer         Type = "printer"
	Processor       Type = "processor"
	WORM            Type = "worm"
	CDROM           Type = "cd/dvd"
	Scanner         Type = "scanner"
	Optical         Type = "optical"
	Changer         Type = "changer"
	Comms           Type = "communications"
	ArrayController Type = "array controller"
	Enclosure       Type = "enclosure"
	SimplifiedDisk  Type = "simplified disk"
	CardReader      Type = "card reader"
	Bridge          Type = "bridge"
	ObjectStorage   Type = "object storage"
	Automation      Type = "automation interface"
	ZonedDisk       Type = "zoned disk"
	WellKnown       Type = "well-known unit"
	Unknown         Type = "unknown"
)

// Problem is something wrong with a device, a port or a remote port.
type Problem struct {
	// Kind is what sort of problem it is.
	Kind ProblemKind

	// Text says it in a sentence, naming what it is about.
	Text string
}

// ProblemKind is what sort of problem a [Problem] is.
type ProblemKind string

// The problems. A device's: SinglePath, a device with one path only; NoPath,
// none usable; PathDown, some of its paths not working; SharedCard and
// SharedFabric, working paths that all go through one card or one Fibre
// Channel fabric; NoIdentifier, a device that cannot be matched across paths.
// A port's or remote's: PortDown, RemoteDown. A path in standby is not a
// problem. [Grown] returns the other two: PathErrors, I/O errors or timeouts
// on a path, and LinkErrors, a Fibre Channel port's link errors, counted
// between two reads.
const (
	SinglePath   ProblemKind = "single-path"
	NoPath       ProblemKind = "no-path"
	PathDown     ProblemKind = "path-down"
	SharedCard   ProblemKind = "shared-card"
	SharedFabric ProblemKind = "shared-fabric"
	PathErrors   ProblemKind = "path-errors"
	NoIdentifier ProblemKind = "no-identifier"
	PortDown     ProblemKind = "port-down"
	RemoteDown   ProblemKind = "remote-down"
	LinkErrors   ProblemKind = "link-errors"
)

// List reads the paths to SAN storage that the kernel knows of, as any user,
// without sending anything. Devices attached to this machine itself are left
// out unless [IncludeLocal] is given; device details and Fibre Channel link
// counters are read only with [Detailed]; [Root] reads a copy of /sys instead
// of the system's own.
//
// A machine without any is not an error: the Topology is empty. On systems
// other than Linux, without Root, the error wraps errors.ErrUnsupported; an
// error otherwise means sysfs could not be read at all.
func List(opts ...Option) (*Topology, error) {
	s := options(opts)
	root := s.root
	if root == "" {
		if systemRoot == "" {
			return nil, fmt.Errorf("multipath: reading the paths to storage on %s: %w", runtime.GOOS, errors.ErrUnsupported)
		}
		root = systemRoot
		s.live = true
	}
	t, err := openTree(root)
	if err != nil {
		return nil, fmt.Errorf("multipath: %w", err)
	}
	defer t.close()
	return read(t, s), nil
}
