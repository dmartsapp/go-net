package multipath

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// found is one path as read, before paths are put together into devices.
type found struct {
	path   Path
	id     string // the device's identifier, "" when none
	serial string // vendor, model and serial together, when it has no identifier
	typ    Type
	label  string
	dir    string // its attributes' directory, for the details
	block  string // its block device, for the size
	nvme   bool
}

// reader holds what one List reads.
type reader struct {
	t       *tree
	s       settings
	ports   map[string]*Port // by Host
	order   []string         // Hosts, in the order found
	remotes []Remote
	paths   []found
	skip    map[string]bool // SCSI hosts not read: their devices are left out
	unread  []Problem       // what is not read, as NotRead problems
}

func read(t *tree, s settings) *Topology {
	r := &reader{t: t, s: s, ports: map[string]*Port{}, skip: map[string]bool{}}
	r.notRead()
	r.iscsiPorts()
	r.scsiDevices()
	r.nvme()
	top := &Topology{Remotes: r.remotes}
	for _, h := range r.order {
		top.Ports = append(top.Ports, *r.ports[h])
	}
	top.Devices = r.devices()
	top.Problems = append(r.unread, portProblems(top)...)
	sortTopology(top)
	return top
}

// notRead names the SCSI hosts of the transports this package does not read -
// Fibre Channel and SAS - so that their devices are left out rather than shown
// as the machine's own. Only the class directories' names are read.
func (r *reader) notRead() {
	for _, c := range []struct{ class, what string }{{"class/fc_host", "Fibre Channel"}, {"class/sas_host", "SAS"}} {
		for _, h := range r.t.list(c.class) {
			r.skip[h] = true
			r.unread = append(r.unread, notReadProblem(h, "a "+c.what+" port", c.what))
		}
	}
}

func notReadProblem(name, is, what string) Problem {
	return Problem{Kind: NotRead, Text: fmt.Sprintf("%s is %s: not read, and the devices behind it are left out - go-net has not been run on %s hardware", name, is, what)}
}

func (r *reader) addPort(p Port) {
	if _, ok := r.ports[p.Host]; !ok {
		r.order = append(r.order, p.Host)
	}
	r.ports[p.Host] = &p
}

// iSCSI: /sys/class/iscsi_host (the local end of each session's SCSI host),
// /sys/class/iscsi_session and iscsi_connection. CHAP attributes are never
// read.
func (r *reader) iscsiPorts() {
	for _, h := range r.t.list("class/iscsi_host") {
		base := "class/iscsi_host/" + h
		addr := r.t.read(base + "/ipaddress")
		r.addPort(Port{
			Transport: ISCSI,
			Host:      h,
			Name:      r.t.read(base + "/initiatorname"),
			Address:   addr,
			Card:      r.cardOf(r.t.read(base+"/netdev"), addr),
		})
	}
	conns := r.t.list("class/iscsi_connection")
	for _, sess := range r.t.list("class/iscsi_session") {
		base := "class/iscsi_session/" + sess
		rem := Remote{
			Transport: ISCSI,
			ID:        sess,
			Port:      component(r.t.real(base+"/device"), reHost),
			Name:      r.t.read(base + "/targetname"),
			State:     r.t.read(base + "/state"),
		}
		prefix := "connection" + strings.TrimPrefix(sess, "session") + ":"
		for _, c := range conns {
			if strings.HasPrefix(c, prefix) {
				cb := "class/iscsi_connection/" + c
				a, p := r.t.read(cb+"/persistent_address"), r.t.read(cb+"/persistent_port")
				if a == "" {
					a, p = r.t.read(cb+"/address"), r.t.read(cb+"/port")
				}
				if a != "" {
					rem.Address = net.JoinHostPort(a, p)
				}
				break
			}
		}
		r.remotes = append(r.remotes, rem)
	}
}

var (
	reRemote = regexp.MustCompile(`^session[0-9]+$`)
	reST     = regexp.MustCompile(`^st[0-9]+$`)
)

// SCSI devices: /sys/class/scsi_device/H:C:T:L, each one path.
func (r *reader) scsiDevices() {
	for _, a := range r.t.list("class/scsi_device") {
		dev := "class/scsi_device/" + a + "/device"
		real := r.t.real(dev)
		host := component(real, reHost)
		if r.skip[host] {
			continue
		}
		tr := Local
		if p, ok := r.ports[host]; ok {
			tr = p.Transport
		}
		if tr == Local && !r.s.local {
			continue
		}
		remote := component(real, reRemote)
		f := found{dir: dev, typ: scsiType(number(r.t.read(dev + "/type")))}
		f.path = Path{
			Address:   a,
			Transport: tr,
			Host:      host,
			Remote:    remote,
			State:     r.t.read(dev + "/state"),
			Access:    r.t.read(dev + "/access_state"),
			Preferred: r.t.read(dev+"/preferred_path") == "1",
			IOErrors:  count(r.t.read(dev + "/ioerr_cnt")),
			Timeouts:  count(r.t.read(dev + "/iotmo_cnt")),
		}
		if p, ok := r.ports[host]; ok {
			f.path.From = p.Name
		}
		for _, rem := range r.remotes {
			if rem.ID == remote {
				f.path.To = rem.Name
			}
		}
		f.path.Device, f.block = r.scsiName(dev)
		f.id = r.t.read(dev + "/wwid")
		if f.id == "" {
			f.id = vpdID(r.t.bytes(dev + "/vpd_pg83"))
		}
		if f.id == "" {
			if s := vpdSerial(r.t.bytes(dev + "/vpd_pg80")); s != "" {
				f.serial = r.t.read(dev+"/vendor") + "\x00" + r.t.read(dev+"/model") + "\x00" + s
			}
		}
		if f.block != "" {
			f.label = r.dmLabel(dev + "/block/" + f.block + "/holders")
		}
		r.paths = append(r.paths, f)
	}
}

// scsiName is the system's name for a SCSI device - its disk, tape drive,
// changer or generic device, in that order - and the disk's name alone.
func (r *reader) scsiName(dev string) (name, block string) {
	if b := r.t.list(dev + "/block"); len(b) > 0 {
		return b[0], b[0]
	}
	for _, s := range r.t.list(dev + "/scsi_tape") {
		if reST.MatchString(s) {
			return s, ""
		}
	}
	if c := r.t.list(dev + "/scsi_changer"); len(c) > 0 {
		return c[0], ""
	}
	if g := r.t.list(dev + "/scsi_generic"); len(g) > 0 {
		return g[0], ""
	}
	return "", ""
}

// dmLabel is the name of the dm-multipath map that holds a disk, if any: the
// system's own multipath layer. Other device-mapper devices (LVM, crypt) are
// not multipath maps and are not named.
func (r *reader) dmLabel(holders string) string {
	for _, h := range r.t.list(holders) {
		if strings.HasPrefix(r.t.read(holders+"/"+h+"/dm/uuid"), "mpath-") {
			return r.t.read(holders + "/" + h + "/dm/name")
		}
	}
	return ""
}

var (
	rePathNS   = regexp.MustCompile(`^nvme[0-9]+c[0-9]+n[0-9]+$`)
	rePlainNS  = regexp.MustCompile(`^nvme[0-9]+n[0-9]+$`)
	reCtrlPart = regexp.MustCompile(`c[0-9]+n`)
)

// NVMe: /sys/class/nvme/nvmeX, each controller one path to each namespace it
// has; with NVMe's own multipathing, a namespace's paths are nvmeXcYnZ and
// the device is nvmeXnZ.
func (r *reader) nvme() {
	for _, c := range r.t.list("class/nvme") {
		base := "class/nvme/" + c
		tr := Local
		switch r.t.read(base + "/transport") {
		case "tcp":
			tr = NVMeTCP
		case "loop":
			tr = NVMeLoop
		case "fc":
			r.unread = append(r.unread, notReadProblem(c, "an NVMe over FC controller", "NVMe over FC"))
			continue
		case "rdma":
			r.unread = append(r.unread, notReadProblem(c, "an NVMe over RDMA controller", "NVMe over RDMA"))
			continue
		}
		if tr == Local && !r.s.local {
			continue
		}
		addr := r.t.read(base + "/address")
		fields := addressFields(addr)
		p := Port{Transport: tr, Host: c, Name: r.t.read(base + "/hostnqn")}
		if tr == NVMeTCP {
			p.Address = fields["src_addr"]
			p.Card = r.cardOf(fields["host_iface"], p.Address)
		}
		state := r.t.read(base + "/state")
		rem := Remote{Transport: tr, ID: c, Port: c, Name: r.t.read(base + "/subsysnqn"), Address: remoteAddress(addr), State: state}
		r.addPort(p)
		r.remotes = append(r.remotes, rem)
		for _, e := range r.t.list(base) {
			multi := rePathNS.MatchString(e)
			if !multi && !rePlainNS.MatchString(e) {
				continue
			}
			ns := base + "/" + e
			head := ""
			if multi {
				head = reCtrlPart.ReplaceAllString(e, "n")
			}
			id := r.t.read(ns + "/wwid")
			nsid := r.t.read(ns + "/nsid")
			if head != "" {
				if id == "" {
					id = r.t.read("block/" + head + "/wwid")
				}
				if nsid == "" {
					nsid = r.t.read("block/" + head + "/nsid")
				}
			}
			r.paths = append(r.paths, found{
				path: Path{
					Device:    e,
					Address:   c + "/" + nsid,
					Transport: tr,
					Host:      c,
					From:      p.Name,
					Remote:    c,
					To:        rem.Name,
					State:     state,
					Access:    r.t.read(ns + "/ana_state"),
				},
				id:    id,
				typ:   Disk,
				label: head,
				dir:   ns,
				block: e,
				nvme:  true,
			})
		}
	}
}

// addressFields splits an NVMe transport address
// (traddr=10.0.0.1,trsvcid=4420,src_addr=10.0.0.2) into its fields.
func addressFields(addr string) map[string]string {
	m := map[string]string{}
	for f := range strings.SplitSeq(addr, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok {
			m[k] = v
		}
	}
	return m
}

// remoteAddress is an NVMe transport address without this machine's own
// fields.
func remoteAddress(addr string) string {
	var keep []string
	for f := range strings.SplitSeq(addr, ",") {
		k, _, _ := strings.Cut(strings.TrimSpace(f), "=")
		switch k {
		case "src_addr", "host_traddr", "host_iface", "":
			continue
		}
		keep = append(keep, strings.TrimSpace(f))
	}
	return strings.Join(keep, ",")
}

// cardOf is the card of the network interface named, or else of the one that
// has the address: on the system itself, from its interface table; in a copy
// of /sys, from the copy's go-net-capture/ifaddrs, when it has one.
func (r *reader) cardOf(iface, addr string) string {
	if iface == "" || iface == "default" || iface == "<NULL>" {
		iface = r.ifaceWith(addr)
	}
	if iface == "" {
		return ""
	}
	return card(r.t.real("class/net/" + iface + "/device"))
}

func (r *reader) ifaceWith(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if r.s.live {
		ifs, err := net.Interfaces()
		if err != nil {
			return ""
		}
		for _, i := range ifs {
			as, err := i.Addrs()
			if err != nil {
				continue
			}
			for _, x := range as {
				if n, ok := x.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == a {
						return i.Name
					}
				}
			}
		}
		return ""
	}
	for line := range strings.SplitSeq(r.t.read("go-net-capture/ifaddrs"), "\n") {
		f := strings.Fields(line)
		for _, x := range f[min(1, len(f)):] {
			if ip, err := netip.ParseAddr(strings.Split(x, "/")[0]); err == nil && ip.Unmap() == a {
				return f[0]
			}
		}
	}
	return ""
}

// size is a disk's capacity in bytes, from its 512-byte sectors.
func (r *reader) size(f found) int64 {
	if f.block == "" {
		return 0
	}
	name := "class/scsi_device/" + f.path.Address + "/device/block/" + f.block + "/size"
	if f.nvme {
		name = f.dir + "/size"
	}
	n, err := strconv.ParseInt(r.t.read(name), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n * 512
}
