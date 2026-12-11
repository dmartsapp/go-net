package iface

import (
	"net"
	"testing"
)

// List and ByName work everywhere and agree with the standard library.
func TestListAgreesWithTheStandardLibrary(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	std, _ := net.Interfaces()
	if len(list) != len(std) {
		t.Errorf("%d links, the standard library sees %d", len(list), len(std))
	}
	for _, i := range std {
		l, err := ByName(i.Name)
		if err != nil || l.Index != i.Index || l.Flags&net.FlagUp != i.Flags&net.FlagUp {
			t.Errorf("%s: %+v %v", i.Name, l, err)
		}
	}
}
