package neigh_test

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/neigh"
)

// Taking over a VIP: make sure no one else has it, then tell the link it is
// here now.
func Example() {
	vip := netip.MustParseAddr("192.0.2.10")
	mac, taken, err := neigh.ProbeAsRoot(vip, time.Second)
	if err != nil {
		log.Fatal(err)
	}
	if taken {
		log.Fatalf("%s is in use by %s", vip, mac)
	}
	// ... add the address (go-net/addr), then:
	for range 3 {
		if err := neigh.AnnounceAsRoot(vip); err != nil {
			log.Fatal(err)
		}
		time.Sleep(time.Second)
	}
}

func ExampleTable() {
	table, err := neigh.Table()
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range table {
		fmt.Println(n.Addr, n.MAC, n.Interface, n.State)
	}
}

func ExampleNeighbour() {
	table, err := neigh.Table()
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range table {
		if n.Router {
			fmt.Println("an IPv6 router:", n.Addr, "on", n.Interface)
		}
		if !n.State.Usable() {
			fmt.Println("not reachable now:", n.Addr)
		}
	}
}

func ExampleLookup() {
	n, ok, err := neigh.Lookup(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		log.Fatal(err)
	}
	if !ok {
		fmt.Println("not in the table: nothing sent to it lately")
		return
	}
	fmt.Println(n.MAC, n.State)
}

func ExampleResolve() {
	// Any user: the system resolves it to send one empty datagram.
	n, ok, err := neigh.Resolve(netip.MustParseAddr("192.168.1.1"), 2*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	if !ok {
		fmt.Println("no answer: no one on the link has it")
		return
	}
	fmt.Println(n.Addr, "is at", n.MAC, "on", n.Interface)
}

func ExampleProbeAsRoot() {
	// Asked on the link directly, the system's table aside.
	mac, answered, err := neigh.ProbeAsRoot(netip.MustParseAddr("192.0.2.10"), time.Second)
	if err != nil {
		log.Fatal(err)
	}
	if answered {
		fmt.Println("in use, by", mac)
	} else {
		fmt.Println("free")
	}
}

func ExampleProbeAllAsRoot() {
	vips := []netip.Addr{
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("192.0.2.11"),
		netip.MustParseAddr("2001:db8::10"),
	}
	// All at once: one wait for every address, IPv4 and IPv6 together.
	holders, err := neigh.ProbeAllAsRoot(vips, time.Second)
	if err != nil {
		log.Fatal(err)
	}
	for _, v := range vips {
		if mac, ok := holders[v]; ok {
			fmt.Println(v, "held by", mac)
		}
	}
}

func ExampleAnnounceAsRoot() {
	// Gratuitous ARP (IPv4) or an unsolicited Neighbor Advertisement (IPv6),
	// from the interface that has the address.
	for _, vip := range []string{"192.0.2.10", "2001:db8::10"} {
		if err := neigh.AnnounceAsRoot(netip.MustParseAddr(vip)); err != nil {
			log.Fatal(err)
		}
	}
}

func ExamplePinAsRoot() {
	mac, err := net.ParseMAC("52:54:00:aa:bb:01")
	if err != nil {
		log.Fatal(err)
	}
	// A backend's address pinned to its MAC: no ARP answer can move it.
	if err := neigh.PinAsRoot(netip.MustParseAddr("10.0.0.31"), mac); err != nil {
		log.Fatal(err)
	}
}

func ExampleUnpinAsRoot() {
	err := neigh.UnpinAsRoot(netip.MustParseAddr("10.0.0.31"))
	if errors.Is(err, syscall.ENOENT) {
		fmt.Println("no entry")
	} else if err != nil {
		log.Fatal(err)
	}
}

func ExampleOption() {
	opts := []neigh.Option{neigh.On("eth1")}
	if mac, err := net.ParseMAC("52:54:00:aa:bb:02"); err == nil {
		opts = append(opts, neigh.MAC(mac))
	}
	if err := neigh.AnnounceAsRoot(netip.MustParseAddr("192.0.2.10"), opts...); err != nil {
		log.Fatal(err)
	}
}

func ExampleOn() {
	// Ask on eth1, whatever the routing table says.
	_, answered, err := neigh.ProbeAsRoot(netip.MustParseAddr("192.0.2.10"), time.Second, neigh.On("eth1"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(answered)
}

func ExampleMAC() {
	// Announce as a virtual MAC shared by a pair of machines (VRRP-style).
	vmac, err := net.ParseMAC("00:00:5e:00:01:0a")
	if err != nil {
		log.Fatal(err)
	}
	if err := neigh.AnnounceAsRoot(netip.MustParseAddr("192.0.2.10"), neigh.MAC(vmac)); err != nil {
		log.Fatal(err)
	}
}

func ExampleSource() {
	// An IPv6 solicitation from this address, not the interface's first.
	_, _, err := neigh.ProbeAsRoot(netip.MustParseAddr("2001:db8::10"), time.Second, neigh.Source(netip.MustParseAddr("2001:db8::2")))
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleState() {
	s := neigh.Reachable
	fmt.Println(s, s.Usable())
	s = neigh.Stale | neigh.Permanent
	fmt.Println(s, s.Usable())
	// Output:
	// REACHABLE true
	// STALE|PERMANENT true
}

func ExampleState_String() {
	fmt.Println(neigh.Incomplete)
	fmt.Println(neigh.Failed)
	fmt.Printf("%q\n", neigh.State(0)) // macOS and the BSDs do not say
	// Output:
	// INCOMPLETE
	// FAILED
	// ""
}

func ExampleState_Usable() {
	for _, s := range []neigh.State{neigh.Reachable, neigh.Stale, neigh.Incomplete, neigh.Failed} {
		fmt.Println(s, s.Usable())
	}
	// Output:
	// REACHABLE true
	// STALE true
	// INCOMPLETE false
	// FAILED false
}
