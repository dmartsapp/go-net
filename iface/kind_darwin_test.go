package iface

import "testing"

// What SIOCGIFTYPE reported on a Mac (macOS 27, 2026-12-21), and what
// ifconfig -v there said of each.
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
		{"an Ethernet subfamily not seen", 6, 2, 2, ""},
		{"a family not seen", 135, 5, 0, ""},
	} {
		if got := darwinKind(c.ift, c.family, c.subfamily); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
