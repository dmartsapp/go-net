package multipath

// Option changes what [List] reads. Every one is optional; when one is given
// twice the last wins, and nil options are skipped.
type Option func(*settings)

type settings struct {
	detailed bool
	local    bool
	root     string
	live     bool // reading the system's own /sys, not a copy
}

// Detailed reads what each device reports of itself - vendor, model,
// revision, serial number, size - and each Fibre Channel port's link error
// counters. Without it these are left empty: reading the counters makes the
// HBA's driver ask the card, which takes time on every port.
func Detailed() Option { return func(s *settings) { s.detailed = true } }

// IncludeLocal includes the devices attached to this machine itself - ATA,
// virtio, USB, PCIe NVMe, and software such as scsi_debug and LIO's tcm_loop -
// with Transport [Local]. Without it they are left out, or every boot disk
// would be a device with one path.
func IncludeLocal() Option { return func(s *settings) { s.local = true } }

// Root reads a copy of a Linux machine's /sys under dir - one made by the
// module's capture.sh, say - instead of this system's own, on any system.
// Where a copy has no record of which network interface has which address
// (go-net-capture/ifaddrs), iSCSI and NVMe/TCP ports have no Card.
func Root(dir string) Option { return func(s *settings) { s.root = dir } }

func options(opts []Option) settings {
	var s settings
	for _, o := range opts {
		if o != nil {
			o(&s)
		}
	}
	return s
}
