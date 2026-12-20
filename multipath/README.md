# multipath

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/multipath.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/multipath)

The paths from a Linux machine to its SAN storage, as any user, sending nothing. It reads iSCSI (the sessions the machine already has) and NVMe over TCP. It returns:
- the ports on both ends of each path;
- the devices each path reaches: disks, tape drives, changers, ...;
- which of those are **the same device on several paths**;
- which paths are down or in standby;
- what is wrong: a device with one path only, paths that all go through one card, a remote port lost;
- the errors counted on paths, and which grew between two reads.

**Fibre Channel, SAS, and NVMe over FC or RDMA are not read.** go-net offers only what it has been run on, and there was no such hardware to run it on. A machine that has them gets a `NotRead` problem naming each such port or controller, and the devices behind it are left out - never shown as the machine's own. They come once there is hardware to test them on ([Help wanted](https://github.com/dmartsapp/shint/wiki/Help-wanted)).

Part of [go-net](https://github.com/dmartsapp/go-net). It is what [shint](https://github.com/dmartsapp/shint)'s `multipath` reads. The standard library only.

```bash
go get github.com/dmartsapp/go-net/multipath@latest
```

## Reading

```go
import "github.com/dmartsapp/go-net/multipath"

t, err := multipath.List()
for _, d := range t.Devices {
	fmt.Println(d.Type, d.Label, d.ID, len(d.Paths), "paths,", d.Usable, "usable,", d.Independent, "independent")
	for _, p := range d.Paths {
		fmt.Println("  ", p.Device, p.Address, p.Transport, p.From, "->", p.To, p.State, p.Access)
	}
	for _, p := range d.Problems {
		fmt.Println("  !", p.Text)
	}
}
```

**`Topology`** has four parts:
- **`Ports`**: this machine's ends. iSCSI sessions' local ends (initiator IQN, source address), NVMe controllers' host ends (host NQN, source address). Each has the PCI address of the network **card** it leaves through.
- **`Remotes`**: the storage's ends. iSCSI sessions and their portals; NVMe controllers and their subsystems.
- **`Devices`**: each device once, with every path to it.
- **`Problems`**: those that are not one device's: a remote port lost, and what is not read.

**A device's paths are put together by the device's own identifier**, never by the names the system gives each path. For SCSI that is the logical unit's designator in VPD page 0x83, as the kernel's `wwid` attribute has it. For NVMe it is the namespace's NGUID, EUI-64 or UUID. Without an identifier, a device is matched by vendor, model and serial number together, and `Match` says `BySerial`. With neither, each path stays a device of its own, with a `NoIdentifier` problem.

A path is **usable** when the device runs on it and its access state (ALUA, ANA) is active. It is **standby** when it works but the storage keeps it in reserve: that is not a fault. `Independent` counts the working paths that leave through different cards. Two paths through one network card are two paths but one point of failure.

| Problem | When |
|---|---|
| `SinglePath` | a device has one path only |
| `NoPath` | none of its paths is usable |
| `PathDown` | some of its paths do not work |
| `SharedCard` | its working paths all go through one card |
| `NoIdentifier` | it cannot be matched across paths |
| `RemoteDown` | a remote port is lost: an iSCSI session failed, an NVMe controller is not live |
| `NotRead` | a Fibre Channel or SAS port, or an NVMe over FC or RDMA controller: not read, and its devices left out |
| `PathErrors` | from `Grown`: I/O errors or timeouts on a path, counted between two reads |

**Labels.** `Device.Label` is the name the system's own multipath layer gives the device: the dm-multipath map (`mpatha`), or NVMe's multipath device (`nvme1n1`). Only the name is taken, never the layer's health. **Third-party multipath drivers** (PowerPath and the like) are not read.

**Tape.** Linux has no multipath for tape, so each path to a tape drive is a drive of its own to the system: `st0` and `st1` may be one drive, and here they are one `Device` when they report one identifier.

## Options

| Option | What it does |
|---|---|
| `Detailed()` | Reads what each device reports of itself: vendor, model, revision, serial number, size. Without it these stay empty: a hardware detail is read only when asked for. |
| `IncludeLocal()` | Includes the devices attached to the machine itself: ATA, virtio, USB, PCIe NVMe, and software such as scsi_debug and LIO's tcm_loop. Their `Transport` is `Local`. Without it they are left out, or every boot disk would be a device with one path. |
| `Root(dir)` | Reads a copy of a Linux machine's `/sys` under `dir` instead of the system's own, on any system. |

## Errors that are counted

Paths carry the commands that ended in an error and that timed out (`IOErrors`, `Timeouts`). These are totals since the kernel found the device. They include the kernel's own probing: a command the device does not support, a drive with no medium. **So a total above zero is no fault, and `List` raises no problem for it.** `Grown(before, after)` compares two reads and returns the paths whose counters grew between them.

```go
before, _ := multipath.List()
time.Sleep(10 * time.Second)
after, _ := multipath.List()
for _, p := range multipath.Grown(before, after) {
	fmt.Println(p.Text)
}
```

## What it cannot see

- **It is the kernel's view**, read from sysfs, and only as fresh as the kernel's own. No command goes to a device and nothing under `/dev` is opened. To know a disk answers now, do I/O to it.
- **The kernel forgets some of what it lost.** An iSCSI session that failed stays `FAILED`, with its devices offline, until it is logged out; a session logged out takes its devices with it. So a device on one path now may have lost others.
- **Not readable without root, so not read:** iSCSI CHAP settings, and anything that would mean sending a command to a device.
- **Fibre Channel, SAS, and NVMe over FC or RDMA: no hardware, so no option.** They are named in `NotRead` problems, never read. If you have an HBA, SAS with two paths or NVMe over RDMA or FC and can lend access, see [Help wanted](https://github.com/dmartsapp/shint/wiki/Help-wanted).
- **Linux only.** On other systems `List` returns an error that wraps `errors.ErrUnsupported`, unless `Root` points it at a copy of a Linux machine's `/sys`.

## Copies of /sys

`capture.sh` writes, as text, what this module reads from a machine's `/sys`. It is read-only; run it as any user:

```bash
sh capture.sh > san-host.txt
```

The copy holds the machine's WWNs, IQNs, NQNs, serial numbers and network addresses: look through it before you send it to anyone. It copies the Fibre Channel and SAS parts too, which this module does not read: a copy from a machine that has them helps whoever adds them, once there is hardware to test on. The tests read copies like it (`testdata/`, built into a tree by `sysfs()` in `manifest_test.go`). `qemu.txt` there is a real one.

## Example

```bash
cd examples
go run ./multipath                 # the SAN's paths, over iSCSI and NVMe over TCP
go run ./multipath local detailed  # and the machine's own devices, with details
go run ./multipath json
```
