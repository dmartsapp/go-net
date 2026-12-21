package iface

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// What SIOCGIFTYPE reported on a Mac (macOS 27, 2026-12-21) and on
// GitHub's macos-latest runner, and what ifconfig -v there said of each.
func TestDarwinKind(t *testing.T) {
	for _, c := range []struct {
		name                   string
		ift, family, subfamily uint32
		want                   string
	}{
		{"lo0", 24, 1, 0, "loopback"},
		{"gif0", 55, 10, 0, "gif"},
		{"stf0", 57, 12, 0, "stf"},
		{"anpi0 (USB Ethernet)", 6, 2, 1, "ethernet"},
		{"en1 (IP over Thunderbolt)", 6, 2, 4, "thunderbolt"},
		{"bridge0", 209, 2, 0, "bridge"},
		{"en0 (Wi-Fi)", 6, 2, 3, "wifi"},
		{"utun0", 1, 17, 0, "utun"},
		{"vmenet0 (Ethernet)", 6, 2, 9, "ethernet"},
		{"en0 on a CI runner (Ethernet)", 6, 2, 0, "ethernet"},
		{"XHC12 on a CI runner (no type)", 1, 2, 1, ""},
		{"an Ethernet subfamily not seen", 6, 2, 2, ""},
		{"a family not seen", 135, 5, 0, ""},
	} {
		if got := darwinKind(c.ift, c.family, c.subfamily); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Each interface's SIOCGIFTYPE values beside what ifconfig -v says of it,
// for adding kinds seen on other Macs (CI's runners) to darwinKind.
func TestDarwinRawTypes(t *testing.T) {
	links, err := List()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	for _, l := range links {
		var r ifreqType
		copy(r.name[:len(r.name)-1], l.Name)
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocgiftype, uintptr(unsafe.Pointer(&r))) //nolint:gosec // G103: as kinds does
		out, _ := exec.Command("/sbin/ifconfig", "-v", l.Name).Output()
		said := ""
		for _, line := range strings.Split(string(out), "\n") {
			if s := strings.TrimSpace(line); strings.HasPrefix(s, "type:") {
				said = s
			}
		}
		t.Logf("%-10s ift=%-3d family=%-2d subfamily=%-2d errno=%d kind=%q ifconfig %q", l.Name, r.ift, r.family, r.subfamily, e, l.Kind, said)
	}
}
