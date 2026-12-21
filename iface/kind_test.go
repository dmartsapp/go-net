package iface

import (
	"net"
	"runtime"
	"testing"
)

// The kinds each system may report: the ones seen on a real machine of it.
// Linux reports its drivers' names, so any kind is possible there.
var seenKinds = map[string]map[string]bool{
	"darwin":  {"loopback": true, "ethernet": true, "wifi": true, "thunderbolt": true, "bridge": true, "gif": true, "stf": true, "utun": true},
	"freebsd": {"loopback": true, "ethernet": true},
	"netbsd":  {"loopback": true, "ethernet": true},
	"openbsd": {"loopback": true, "ethernet": true, "enc": true, "pflog": true},
	"windows": {"loopback": true, "ethernet": true},
	"solaris": {"loopback": true},
	"illumos": {"loopback": true},
}

// The loopback interface is "loopback" everywhere, nothing else is, and no
// system reports a kind not seen on it.
func TestKinds(t *testing.T) {
	links, err := List()
	if err != nil {
		t.Fatal(err)
	}
	loopbacks := 0
	for _, l := range links {
		t.Logf("%-20s %q", l.Name, l.Kind)
		loop := l.Flags&net.FlagLoopback != 0
		if loop {
			loopbacks++
		}
		if loop != (l.Kind == "loopback") {
			t.Errorf("%s: kind %q, loopback flag %v", l.Name, l.Kind, loop)
		}
		if seen, ok := seenKinds[runtime.GOOS]; ok && l.Kind != "" && !seen[l.Kind] {
			t.Errorf("%s: kind %q was never seen on %s", l.Name, l.Kind, runtime.GOOS)
		}
		if b, err := ByName(l.Name); err != nil || b.Kind != l.Kind {
			t.Errorf("ByName(%s): kind %q %v, List: %q", l.Name, b.Kind, err, l.Kind)
		}
	}
	if loopbacks == 0 {
		t.Error("no loopback interface")
	}
}
