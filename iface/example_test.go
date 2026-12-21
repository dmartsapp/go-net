package iface_test

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"syscall"

	"github.com/dmartsapp/go-net/iface"
)

// Every interface, as ip link lists them: any user, every system.
func Example() {
	links, err := iface.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, l := range links {
		kind := l.Kind
		if kind == "" {
			kind = "-"
		}
		fmt.Printf("%d: %s %s mtu %d %s %v\n", l.Index, l.Name, kind, l.MTU, l.HardwareAddr, l.Flags)
	}
}

func ExampleList() {
	links, err := iface.List()
	if err != nil {
		log.Fatal(err)
	}
	// The ones that are up, and not the loopback, with their addresses:
	// en0 [192.168.1.5/24 fe80::1c2a:5bff:fe3e:9d01/64].
	for _, l := range links {
		if l.Flags&net.FlagUp != 0 && l.Flags&net.FlagLoopback == 0 {
			var addrs []netip.Prefix
			for _, a := range l.Addrs {
				addrs = append(addrs, a.Prefix)
			}
			fmt.Println(l.Name, addrs)
		}
	}
}

func ExampleByName() {
	l, err := iface.ByName("eth0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Index, l.Kind, l.MTU, l.HardwareAddr)
}

func ExampleLink() {
	links, err := iface.List()
	if err != nil {
		log.Fatal(err)
	}
	// Kind says what an interface is; on Linux, a virtual one's driver.
	for _, l := range links {
		switch l.Kind {
		case "veth", "bridge", "wireguard", "dummy", "ipip":
			fmt.Println(l.Name, "is a", l.Kind)
		}
	}
}

func ExampleFind() {
	// By name (in any case), or by one of this machine's addresses.
	ifc, err := iface.Find("eth0")
	if err != nil {
		log.Fatal(err) // a *NotFoundError names the interfaces there are
	}
	fmt.Println(ifc.Name, ifc.Addrs)
}

// An address finds the interface that has it, with just that address.
func ExampleFind_address() {
	ifc, err := iface.Find("127.0.0.1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ifc.Addrs)
	// Output: [127.0.0.1]
}

func ExampleInterface() {
	ifc, err := iface.Find("en0")
	if err != nil {
		log.Fatal(err)
	}
	for _, a := range ifc.Addrs {
		fmt.Println(a, a.Is6() && a.IsLinkLocalUnicast()) // fe80::...%en0 carries its zone
	}
}

func ExampleInterface_SourceFor() {
	ifc, err := iface.Find("127.0.0.1")
	if err != nil {
		log.Fatal(err)
	}
	// The address to send to a destination from, of its family. go-net's
	// ping, telnet and dns take this function as their Source.
	src, err := ifc.SourceFor(netip.MustParseAddr("127.0.0.53"))
	fmt.Println(src, err)
	_, err = ifc.SourceFor(netip.MustParseAddr("::1"))
	fmt.Println(err != nil) // no IPv6 address to send from
	// Output:
	// 127.0.0.1 <nil>
	// true
}

func ExampleNotFoundError() {
	_, err := iface.Find("no-such-interface")
	var nf *iface.NotFoundError
	if errors.As(err, &nf) {
		fmt.Println(nf.Name)
		// nf.Available lists the interfaces there are: a hint for the user.
	}
	// Output: no-such-interface
}

func ExampleNotFoundError_Error() {
	_, err := iface.Find("Ethernet 9")
	fmt.Println(err != nil)
	var nf *iface.NotFoundError
	fmt.Println(errors.As(err, &nf) && nf.Error() == err.Error())
	// Output:
	// true
	// true
}

func ExampleAddDummyAsRoot() {
	// A dummy interface to hold VIPs, answering no ARP for them; the next
	// free index unless Index asks for one.
	l, err := iface.AddDummyAsRoot("vip0", iface.NoARP)
	if errors.Is(err, syscall.EEXIST) {
		log.Fatal("vip0 is there already")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Name, l.Index, l.Kind)
}

func ExampleAddVethAsRoot() {
	// veth0 and veth0p: what one sends, the other receives.
	l, err := iface.AddVethAsRoot("veth0")
	if err != nil {
		log.Fatal(err)
	}
	peer, err := iface.ByName("veth0p")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Name, "<->", peer.Name)

	// Named ends, with chosen indexes.
	if _, err := iface.AddVethAsRoot("veth2", iface.Peer("veth3"), iface.Index(500), iface.PeerIndex(501)); err != nil {
		log.Fatal(err)
	}
}

func ExampleAddIPIPAsRoot() {
	// A point-to-point tunnel to 198.51.100.2; the local end and the outer TTL
	// are optional.
	l, err := iface.AddIPIPAsRoot("tun0", netip.MustParseAddr("198.51.100.2"),
		iface.LocalEnd(netip.MustParseAddr("198.51.100.1")),
		iface.TTL(64))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Name, l.Kind)
}

func ExampleAddIPIPExternalAsRoot() {
	// On an IPVS backend: takes the director's IP-in-IP packets, from any
	// director, and unwraps them. One per network namespace.
	if _, err := iface.AddIPIPExternalAsRoot("tunl1"); err != nil {
		log.Fatal(err)
	}
}

func ExampleAddWireGuardAsRoot() {
	// Down until the wg package has set its key; most programs call
	// wg.AddAsRoot, which does all of it.
	l, err := iface.AddWireGuardAsRoot("wg0", iface.Down)
	if err != nil {
		log.Fatal(err) // syscall.EOPNOTSUPP: no wireguard in this kernel
	}
	fmt.Println(l.Kind)
}

func ExampleSetUpAsRoot() {
	if err := iface.SetUpAsRoot("veth0", false); err != nil { // down
		log.Fatal(err)
	}
	if err := iface.SetUpAsRoot("veth0", true); err != nil { // and up again
		log.Fatal(err)
	}
}

func ExampleSetMTUAsRoot() {
	if err := iface.SetMTUAsRoot("veth0", 9000); err != nil {
		log.Fatal(err) // syscall.EINVAL: out of the device's range
	}
}

func ExampleSetHardwareAddrAsRoot() {
	mac, err := net.ParseMAC("52:54:00:12:34:56")
	if err != nil {
		log.Fatal(err)
	}
	if err := iface.SetHardwareAddrAsRoot("veth0", mac); err != nil {
		log.Fatal(err)
	}
}

func ExampleDeleteAsRoot() {
	// veth0p goes with veth0.
	if err := iface.DeleteAsRoot("veth0"); err != nil {
		log.Fatal(err)
	}
}

func ExampleOption() {
	opts := []iface.Option{iface.NoARP}
	if keepDown := true; keepDown {
		opts = append(opts, iface.Down) // configure first, bring up later
	}
	if _, err := iface.AddDummyAsRoot("vip1", opts...); err != nil {
		log.Fatal(err)
	}
}

func ExampleIndex() {
	// The same index on every machine, so configuration can name it.
	l, err := iface.AddDummyAsRoot("vip0", iface.Index(4242))
	if errors.Is(err, syscall.EEXIST) {
		log.Fatal("the name or index 4242 is taken")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Index)
}

func ExamplePeer() {
	if _, err := iface.AddVethAsRoot("host0", iface.Peer("ns0")); err != nil {
		log.Fatal(err)
	}
}

func ExamplePeerIndex() {
	if _, err := iface.AddVethAsRoot("veth4", iface.Index(600), iface.PeerIndex(601)); err != nil {
		log.Fatal(err)
	}
}

func ExampleLocalEnd() {
	// Leave from 203.0.113.1, not whichever address the route picks.
	_, err := iface.AddIPIPAsRoot("tun1", netip.MustParseAddr("198.51.100.9"), iface.LocalEnd(netip.MustParseAddr("203.0.113.1")))
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleTTL() {
	_, err := iface.AddIPIPAsRoot("tun2", netip.MustParseAddr("198.51.100.9"), iface.TTL(32))
	if err != nil {
		log.Fatal(err)
	}
}
